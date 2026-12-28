// SPDX-License-Identifier: GPL-2.0-only
/* Observe native bridge decisions; only the TC flow block forwards packets. */
#include <linux/atomic.h>
#include <linux/debugfs.h>
#include <linux/etherdevice.h>
#include <linux/hashtable.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/ipv6.h>
#include <linux/jhash.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/netfilter_bridge.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/workqueue.h>
#include <net/flow_offload.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/pkt_cls.h>
#include <net/switchdev.h>

static unsigned int idle_sec = 30, hit_thresh = 8, max_flows = 1024;
static char *bridges;
module_param(idle_sec, uint, 0644);
module_param(hit_thresh, uint, 0644);
module_param(max_flows, uint, 0444);
module_param(bridges, charp, 0444);

#define VID_AMBIGUOUS 0xffff
#define GC_INTERVAL (5 * HZ) /* shorter than MTK's 7s hardware TCP age */
#define ADMIT_THROTTLE (HZ / 4)
#define REJECT_TIMEOUT (15 * HZ)
#define SKETCH_SIZE 256
#define SKETCH_MASK (SKETCH_SIZE - 1)
#define ADMIT_RING_SIZE 32

#define PORT_HW_TC BIT(0)
#define PORT_NO_IN BIT(1)
#define PORT_HAS_PARENT_ID BIT(2)
#define PORT_FT_BOUND BIT(3)
#define PORT_VLAN_VALID BIT(4)
#define PORT_IN_MASK (PORT_HW_TC | PORT_NO_IN)

/* Keep hot observe() fields (node..parent_id) within the first 64B cache line. */
struct br_offload_port {
	struct hlist_node node;
	int ifindex, br_ifindex;
	u16 unique_untagged_vid;
	u8 flags;
	struct netdev_phys_item_id parent_id;
	struct flow_block block;
	struct net_device *dev;
	struct rcu_head rcu;
};
struct tuple {
	struct flow_dissector_key_basic basic;
	struct flow_dissector_key_ports ports;
	struct flow_dissector_key_addrs addr;
};
struct br_path {
	struct tuple tuple;
	struct flow_dissector_key_control control;
	struct flow_dissector_key_meta meta;
	struct flow_dissector_key_eth_addrs eth;
	int br_ifindex, out_ifindex;
	u16 vid, out_vid; /* out_vid == 0 means untagged */
};
/*
 * Installed flows are immutable once published via RCU, except sw_last_seen
 * (observe() only), hw_last_seen (state_mutex only) and revoked (set locklessly).
 * Cache line 0 holds node..IPv4 tuple; cache line 1 holds L2 fields + list.
 */
struct br_flow {
	struct hlist_node node;
	unsigned long sw_last_seen;
	bool revoked;
	struct br_path path;
	struct list_head list;
	unsigned long hw_last_seen, admit_jiffies;
	struct flow_block_cb *cb;
	struct rcu_head rcu;
};
/* Fixed-size admission filter and reject backoff, serialized by admit_lock. */
struct admit_slot {
	u32 hash;
	u8 hits;
	u16 out_vid;
	int in_ifindex, out_ifindex;
	struct flow_dissector_key_eth_addrs eth;
	unsigned long backoff;
};
struct admit_req {
	struct br_path path;
	u32 hash, gen;
};

/*
 * Lock order: RTNL -> state_mutex -> driver locks -> admit_lock.
 * Only state_mutex owners mutate ports, flows and installed.
 * observe() and fdb_notify() are pure RCU readers on flows and installed;
 * admit_lock serializes only the cold miss path (sketch + admit_ring).
 */
static DEFINE_MUTEX(state_mutex);
static DEFINE_SPINLOCK(admit_lock);
static DEFINE_HASHTABLE(ports, 4);
static DEFINE_HASHTABLE(flows, 7);
static LIST_HEAD(installed);
static struct admit_slot sketch[SKETCH_SIZE];
static struct admit_req admit_ring[ADMIT_RING_SIZE];
static unsigned int ring_head, ring_tail, ring_count, nr_flows;
static u32 config_gen;
static atomic_t fdb_gen = ATOMIC_INIT(0);
static bool admitting, stopping;
static unsigned long admitted, rejected, destroyed, destroy_errors;
static struct dentry *debug_dir;
static struct workqueue_struct *wq;
static void admit_fn(struct work_struct *work);
static void gc_fn(struct work_struct *work);
static DECLARE_WORK(admit_work, admit_fn);
static DECLARE_WORK(gc_work, gc_fn);
static DECLARE_DELAYED_WORK(gc_dwork, gc_fn);

static struct net_device *device(int ifindex)
{
	return __dev_get_by_index(&init_net, ifindex);
}

static inline void port_set_flag(struct br_offload_port *p, u8 bit, bool on)
{
	WRITE_ONCE(p->flags, on ? (p->flags | bit) : (p->flags & ~bit));
}

static struct br_offload_port *port_get(int ifindex)
{
	struct br_offload_port *p;

	hash_for_each_possible_rcu(ports, p, node, ifindex, lockdep_is_held(&state_mutex))
		if (p->ifindex == ifindex)
			return p;
	return NULL;
}

static u16 untagged_vid(struct net_device *dev)
{
	struct bridge_vlan_info info;
	u16 vid, found = 0;

	for (vid = 1; vid < VLAN_VID_MASK; vid++) {
		if (br_vlan_get_info(dev, vid, &info) || !(info.flags & BRIDGE_VLAN_INFO_UNTAGGED))
			continue;
		if (found)
			return VID_AMBIGUOUS;
		found = vid;
	}
	return found;
}

/* Private replay callback, not a listener for live switchdev changes. */
static int collect_vlan(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct switchdev_notifier_port_obj_info *info = ptr;
	const struct switchdev_obj_port_vlan *vlan;
	struct br_offload_port *p;

	if (event != SWITCHDEV_PORT_OBJ_ADD || info->obj->id != SWITCHDEV_OBJ_ID_PORT_VLAN)
		return NOTIFY_DONE;
	vlan = SWITCHDEV_OBJ_PORT_VLAN(info->obj);
	if (!(vlan->flags & BRIDGE_VLAN_INFO_UNTAGGED))
		return NOTIFY_DONE;
	p = port_get(info->obj->orig_dev->ifindex);
	if (p && !(p->flags & PORT_VLAN_VALID))
		p->unique_untagged_vid = p->unique_untagged_vid ? VID_AMBIGUOUS : vlan->vid;
	return NOTIFY_DONE;
}

static void refresh_bridge_vlans(struct br_offload_port *target)
{
	struct notifier_block replay = { .notifier_call = collect_vlan };
	struct br_offload_port *q;
	int b, err;

	hash_for_each(ports, b, q, node)
		if (q->br_ifindex == target->br_ifindex && !(q->flags & PORT_VLAN_VALID))
			q->unique_untagged_vid = 0;
	err = switchdev_bridge_port_replay(target->dev, target->dev, NULL, NULL, &replay, NULL);
	hash_for_each(ports, b, q, node) {
		if (q->br_ifindex != target->br_ifindex || (q->flags & PORT_VLAN_VALID))
			continue;
		if (err)
			q->unique_untagged_vid = untagged_vid(q->dev);
		port_set_flag(q, PORT_VLAN_VALID, true);
	}
}

static bool bridge_allowed(const char *name)
{
	const char *p = bridges, *end;
	size_t len = strlen(name);

	if (!p || !*p)
		return true;
	while (*p) {
		end = strchrnul(p, ',');
		if ((size_t)(end - p) == len && !strncmp(p, name, len))
			return true;
		p = *end ? end + 1 : end;
	}
	return false;
}

static bool same_switch(struct br_offload_port *a, struct br_offload_port *b)
{
	return (a->flags & PORT_HAS_PARENT_ID) && (b->flags & PORT_HAS_PARENT_ID) &&
	       netdev_phys_item_id_same(&a->parent_id, &b->parent_id);
}

static void add_port(struct net_device *dev)
{
	struct net_device *br = netdev_master_upper_dev_get(dev);
	struct br_offload_port *p;

	if (!br || !netif_is_bridge_master(br) || !bridge_allowed(br->name) ||
	    port_get(dev->ifindex))
		return;
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return;
	p->ifindex = dev->ifindex;
	p->br_ifindex = br->ifindex;
	p->dev = dev;
	if (tc_can_offload(dev))
		p->flags |= PORT_HW_TC;
	if (!dev_get_port_parent_id(dev, &p->parent_id, true) && p->parent_id.id_len)
		p->flags |= PORT_HAS_PARENT_ID;
	flow_block_init(&p->block);
	hash_add_rcu(ports, &p->node, p->ifindex);
}

/* NF_BR_FORWARD starts after Ethernet. Pulling may relocate skb->data. */
static void *pull_header(struct sk_buff *skb, unsigned int off, unsigned int len)
{
	return pskb_may_pull(skb, off + len) ? skb->data + off : NULL;
}

static bool parse_tuple(struct sk_buff *skb, struct tuple *t, u16 *out_vid, bool *teardown)
{
	__be16 proto = skb->protocol;
	unsigned int off = 0;

	*out_vid = 0;
	*teardown = false;
	if (is_multicast_ether_addr(eth_hdr(skb)->h_dest))
		return false;
	if (skb_vlan_tag_present(skb)) {
		if (skb->vlan_proto != htons(ETH_P_8021Q) || eth_type_vlan(proto))
			return false;
		*out_vid = skb_vlan_tag_get_id(skb);
		if (!*out_vid)
			return false;
	} else if (proto == htons(ETH_P_8021Q)) {
		struct vlan_hdr *vh = pull_header(skb, 0, VLAN_HLEN);
		if (!vh)
			return false;
		*out_vid = ntohs(vh->h_vlan_TCI) & VLAN_VID_MASK;
		if (!*out_vid)
			return false;
		proto = vh->h_vlan_encapsulated_proto;
		off = VLAN_HLEN;
	}
	t->basic.n_proto = proto;
	t->basic.padding = 0;
	if (proto == htons(ETH_P_IP)) {
		struct iphdr *ip = pull_header(skb, off, sizeof(*ip));
		if (!ip || ip->version != 4 || ip->ihl != 5 || ip_is_fragment(ip) || ip->ttl <= 1)
			return false;
		t->addr.v4addrs.src = ip->saddr;
		t->addr.v4addrs.dst = ip->daddr;
		t->basic.ip_proto = ip->protocol;
		off += sizeof(*ip);
	} else if (proto == htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = pull_header(skb, off, sizeof(*ip6));
		if (!ip6 || ip6->version != 6 || ip6->hop_limit <= 1)
			return false;
		t->addr.v6addrs.src = ip6->saddr;
		t->addr.v6addrs.dst = ip6->daddr;
		t->basic.ip_proto = ip6->nexthdr;
		off += sizeof(*ip6);
	} else {
		return false;
	}

	if (t->basic.ip_proto == IPPROTO_TCP) {
		struct tcphdr *tcp = pull_header(skb, off, sizeof(*tcp));
		if (!tcp || tcp->syn)
			return false;
		*teardown = tcp->fin || tcp->rst;
	} else if (t->basic.ip_proto != IPPROTO_UDP || !pull_header(skb, off, sizeof(struct udphdr))) {
		return false;
	}
	memcpy(&t->ports, skb->data + off, sizeof(t->ports));
	return true;
}

static __always_inline struct br_flow *flow_lookup(u32 hash, const struct tuple *t, bool is_v4)
{
	struct br_flow *f;

	hash_for_each_possible_rcu(flows, f, node, hash, lockdep_is_held(&state_mutex)) {
		const struct tuple *ft = &f->path.tuple;

		if (ft->basic.n_proto != (is_v4 ? htons(ETH_P_IP) : htons(ETH_P_IPV6)) ||
		    ft->basic.ip_proto != t->basic.ip_proto ||
		    ft->ports.ports != t->ports.ports)
			continue;
		if (is_v4 ? (ft->addr.v4addrs.src == t->addr.v4addrs.src &&
			     ft->addr.v4addrs.dst == t->addr.v4addrs.dst) :
			    (ipv6_addr_equal(&ft->addr.v6addrs.src, &t->addr.v6addrs.src) &&
			     ipv6_addr_equal(&ft->addr.v6addrs.dst, &t->addr.v6addrs.dst)))
			return f;
	}
	return NULL;
}

static inline bool same_l2_path(int in_a, int out_a, u16 vid_a,
				const struct flow_dissector_key_eth_addrs *eth_a,
				int in_b, int out_b, u16 vid_b, const struct ethhdr *eth_b)
{
	return in_a == in_b && out_a == out_b && vid_a == vid_b &&
	       ether_addr_equal_unaligned(eth_a->dst, eth_b->h_dest) &&
	       ether_addr_equal_unaligned(eth_a->src, eth_b->h_source);
}

static void slot_backoff(u32 hash, unsigned long until)
{
	struct admit_slot *slot = &sketch[hash & SKETCH_MASK];

	slot->hash = hash;
	slot->hits = 0;
	slot->backoff = until;
}

static noinline void observe_eligible(struct sk_buff *skb, struct net_device *out_dev,
				      struct br_offload_port *in, u8 in_flags)
{
	struct br_offload_port *out;
	struct admit_slot *slot;
	struct net_device *br;
	struct admit_req *req;
	struct ethhdr *eth;
	struct br_flow *f;
	struct tuple t;
	unsigned long now;
	u8 out_flags;
	u32 hash, gen;
	u16 out_vid;
	bool teardown, is_v4;

	BUILD_BUG_ON(sizeof(struct tuple) % sizeof(u32));
	BUILD_BUG_ON(offsetofend(struct tuple, addr.v4addrs) != 16);

#ifdef CONFIG_NET_TC_SKB_EXT
	{
		struct tc_skb_ext *ext = skb_ext_find(skb, TC_SKB_EXT);
		if (ext && ext->l2_miss)
			return;
	}
#endif
	out = port_get(out_dev->ifindex);
	if (!out)
		return;
	out_flags = READ_ONCE(out->flags);
	if (in->br_ifindex != out->br_ifindex ||
	    ((in_flags & out_flags & PORT_HAS_PARENT_ID) &&
	     netdev_phys_item_id_same(&in->parent_id, &out->parent_id)))
		return;
	if (!parse_tuple(skb, &t, &out_vid, &teardown))
		return;
	is_v4 = t.basic.n_proto == htons(ETH_P_IP);
	if (is_v4)
		hash = jhash_3words((__force u32)t.addr.v4addrs.src,
				    (__force u32)t.addr.v4addrs.dst,
				    (__force u32)t.ports.ports, t.basic.ip_proto);
	else
		hash = jhash2((const u32 *)&t, sizeof(t) / sizeof(u32), 0);
	if (unlikely(!hash))
		hash = 1; /* 0 denotes an unused sketch slot */
	eth = eth_hdr(skb);

	f = is_v4 ? flow_lookup(hash, &t, true) : flow_lookup(hash, &t, false);
	if (f) {
		bool conflict = !same_l2_path(f->path.meta.ingress_ifindex, f->path.out_ifindex,
					      f->path.out_vid, &f->path.eth,
					      in->ifindex, out->ifindex, out_vid, eth);

		if (teardown || unlikely(conflict)) {
			if (is_valid_ether_addr(eth->h_source) &&
			    is_valid_ether_addr(eth->h_dest) && !READ_ONCE(f->revoked)) {
				WRITE_ONCE(f->revoked, true);
				if (conflict && !teardown) {
					guard(spinlock_bh)(&admit_lock);
					slot_backoff(hash, jiffies + REJECT_TIMEOUT);
				}
				queue_work(wq, &gc_work);
			}
		} else {
			now = jiffies;
			if (READ_ONCE(f->sw_last_seen) != now)
				WRITE_ONCE(f->sw_last_seen, now);
		}
		return;
	}
	if (teardown || READ_ONCE(nr_flows) >= max_flows)
		return;

	gen = READ_ONCE(config_gen);
	now = jiffies;
	guard(spinlock_bh)(&admit_lock);
	slot = &sketch[hash & SKETCH_MASK];
	if (slot->hash == hash) {
		if (time_before(now, slot->backoff))
			return;
		if (slot->hits) {
			if (unlikely(!same_l2_path(slot->in_ifindex, slot->out_ifindex,
						   slot->out_vid, &slot->eth,
						   in->ifindex, out->ifindex, out_vid, eth))) {
				/* Same 5-tuple on two L2 paths: stay on software bridge. */
				slot_backoff(hash, now + REJECT_TIMEOUT);
				return;
			}
			slot->hits++;
		} else {
			slot->in_ifindex = in->ifindex;
			slot->out_ifindex = out->ifindex;
			slot->out_vid = out_vid;
			memcpy(&slot->eth, eth, sizeof(slot->eth));
			slot->hits = 1;
		}
	} else {
		slot->hash = hash;
		slot->in_ifindex = in->ifindex;
		slot->out_ifindex = out->ifindex;
		slot->out_vid = out_vid;
		memcpy(&slot->eth, eth, sizeof(slot->eth));
		slot->backoff = now;
		slot->hits = 1;
	}
	if (slot->hits < READ_ONCE(hit_thresh))
		return;
	slot->hits = 0;
	slot->backoff = now + ADMIT_THROTTLE;

	if (ring_count >= ADMIT_RING_SIZE || stopping ||
	    !is_valid_ether_addr(eth->h_source) || !is_valid_ether_addr(eth->h_dest))
		return;
	br = netdev_master_upper_dev_get_rcu(out_dev);
	if (!br || br->ifindex != out->br_ifindex)
		return;

	req = &admit_ring[ring_tail];
	memset(&req->path, 0, sizeof(req->path));
	if (is_v4) {
		memcpy(&req->path.tuple, &t, offsetofend(struct tuple, addr.v4addrs));
		req->path.control.addr_type = FLOW_DISSECTOR_KEY_IPV4_ADDRS;
	} else {
		req->path.tuple = t;
		req->path.control.addr_type = FLOW_DISSECTOR_KEY_IPV6_ADDRS;
	}
	req->path.meta.ingress_ifindex = in->ifindex;
	memcpy(&req->path.eth, eth, sizeof(req->path.eth));
	req->path.br_ifindex = br->ifindex;
	req->path.out_ifindex = out->ifindex;
	req->path.out_vid = out_vid;
	req->hash = hash;
	req->gen = gen;
	ring_tail = (ring_tail + 1) % ADMIT_RING_SIZE;
	ring_count++;
	queue_work(wq, &admit_work);
}

/* Keep the unsupported-ingress fast path leaf-sized with no stack canary. */
static unsigned int observe(void *priv, struct sk_buff *skb, const struct nf_hook_state *s)
{
	struct br_offload_port *in;
	u8 in_flags;

	if (!s->in || !s->out || s->in == s->out)
		return NF_ACCEPT;
	in = port_get(s->in->ifindex);
	if (!in)
		return NF_ACCEPT;
	in_flags = READ_ONCE(in->flags);
	if ((in_flags & PORT_IN_MASK) != PORT_HW_TC)
		return NF_ACCEPT;
	observe_eligible(skb, s->out, in, in_flags);
	return NF_ACCEPT;
}

static const struct nf_hook_ops hook = {
	.hook = observe, .pf = NFPROTO_BRIDGE, .hooknum = NF_BR_FORWARD,
	.priority = NF_BR_PRI_LAST,
};

static int set_block(struct br_offload_port *p, enum flow_block_command cmd)
{
	struct net_device *dev = p->dev;
	struct flow_block_offload bo = {
		.command = cmd, .binder_type = FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS,
		.net = &init_net, .block = &p->block, .cb_list_head = &p->block.cb_list,
	};
	struct flow_block_cb *cb, *tmp;
	int err = -EOPNOTSUPP;

	INIT_LIST_HEAD(&bo.cb_list);
	if (dev->netdev_ops->ndo_setup_tc)
		err = dev->netdev_ops->ndo_setup_tc(dev, TC_SETUP_FT, &bo);
	if (!err) {
		if (cmd == FLOW_BLOCK_BIND)
			list_splice_init(&bo.cb_list, &p->block.cb_list);
		list_for_each_entry_safe(cb, tmp, &bo.cb_list, list) {
			list_del(&cb->list);
			flow_block_cb_free(cb);
		}
	}
	port_set_flag(p, PORT_FT_BOUND, !list_empty(&p->block.cb_list));
	if (cmd == FLOW_BLOCK_BIND &&
	    (err == -EOPNOTSUPP || (!err && !(p->flags & PORT_FT_BOUND))))
		port_set_flag(p, PORT_NO_IN, true);
	return (p->flags & PORT_FT_BOUND) ? 0 : (err ?: -EOPNOTSUPP);
}

static void remove_port(struct br_offload_port *p)
{
	hash_del_rcu(&p->node);
	if (p->flags & PORT_FT_BOUND)
		set_block(p, FLOW_BLOCK_UNBIND);
	kfree_rcu(p, rcu);
}

static int install(struct br_flow *f, struct flow_block *block, struct net_device *out)
{
	struct br_path *p = &f->path, mask = {};
	const struct flow_dissector_key keys[] = {
		{ FLOW_DISSECTOR_KEY_META, offsetof(struct br_path, meta) },
		{ FLOW_DISSECTOR_KEY_CONTROL, offsetof(struct br_path, control) },
		{ FLOW_DISSECTOR_KEY_BASIC, offsetof(struct br_path, tuple.basic) },
		{ p->control.addr_type, offsetof(struct br_path, tuple.addr) },
		{ FLOW_DISSECTOR_KEY_PORTS, offsetof(struct br_path, tuple.ports) },
		{ FLOW_DISSECTOR_KEY_ETH_ADDRS, offsetof(struct br_path, eth) },
	};
	struct flow_cls_offload cls = {
		.command = FLOW_CLS_REPLACE, .cookie = (unsigned long)f,
		.common.protocol = p->tuple.basic.n_proto,
		.rule = flow_rule_alloc(4 + !!p->out_vid),
	};
	struct flow_dissector dissector;
	struct flow_action_entry *a;
	struct flow_block_cb *cb;
	const u8 *macs = (const u8 *)&p->eth;
	int i, err = -EOPNOTSUPP;

	if (!cls.rule)
		return -ENOMEM;
	skb_flow_dissector_init(&dissector, keys, ARRAY_SIZE(keys));
	mask.meta.ingress_ifindex = -1;
	mask.control.addr_type = 0xffff;
	memset(&mask.tuple, 0xff, sizeof(mask.tuple));
	mask.tuple.basic.padding = 0;
	memset(&mask.eth, 0xff, sizeof(mask.eth));
	cls.rule->match = (struct flow_match){ .dissector = &dissector, .key = p, .mask = &mask };
	a = cls.rule->action.entries;
	for (i = 0; i < sizeof(p->eth); i += 4, a++) {
		a->id = FLOW_ACTION_MANGLE;
		a->mangle.htype = FLOW_ACT_MANGLE_HDR_TYPE_ETH;
		a->mangle.offset = i;
		a->mangle.mask = 0;
		memcpy(&a->mangle.val, macs + i, 4);
	}
	if (p->out_vid) {
		a->id = FLOW_ACTION_VLAN_PUSH;
		a->vlan.proto = htons(ETH_P_8021Q);
		a->vlan.vid = p->out_vid;
		a++;
	}
	a->id = FLOW_ACTION_REDIRECT;
	a->dev = out;
	list_for_each_entry(cb, &block->cb_list, list) {
		err = cb->cb(TC_SETUP_CLSFLOWER, &cls, cb->cb_priv);
		if (!err) {
			f->cb = cb;
			break;
		}
	}
	kfree(cls.rule);
	return err;
}

static bool forwarding(struct net_device *dev, struct net_device *br)
{
	return dev && netif_running(dev) && netif_carrier_ok(dev) &&
	       netdev_master_upper_dev_get(dev) == br &&
	       br_port_get_stp_state(dev) == BR_STATE_FORWARDING &&
	       !br_port_flag_is_set(dev, BR_PORT_LOCKED | BR_VLAN_TUNNEL);
}

static void drop_flow(struct br_flow *f)
{
	struct flow_cls_offload cls = {
		.command = FLOW_CLS_DESTROY, .cookie = (unsigned long)f,
		.common.protocol = f->path.tuple.basic.n_proto,
	};

	hash_del_rcu(&f->node);
	list_del_rcu(&f->list);
	WRITE_ONCE(nr_flows, nr_flows - 1);
	if (f->cb->cb(TC_SETUP_CLSFLOWER, &cls, f->cb->cb_priv))
		destroy_errors++;
	else
		destroyed++;
	kfree_rcu(f, rcu);
}

static void flush_flows(int ifindex)
{
	struct br_flow *f, *next;

	list_for_each_entry_safe(f, next, &installed, list)
		if (!ifindex || f->path.br_ifindex == ifindex || f->path.out_ifindex == ifindex ||
		    f->path.meta.ingress_ifindex == ifindex)
			drop_flow(f);
}

static int admit_one(struct admit_req *req)
{
	struct br_path *p = &req->path;
	struct net_device *br = device(p->br_ifindex);
	struct net_device *in = device(p->meta.ingress_ifindex);
	struct net_device *out = device(p->out_ifindex);
	struct br_offload_port *port = port_get(p->meta.ingress_ifindex);
	struct br_offload_port *out_port = port_get(p->out_ifindex);
	bool is_v4 = p->tuple.basic.n_proto == htons(ETH_P_IP);
	struct bridge_vlan_info vinfo;
	struct br_flow *f;
	u32 fgen;
	int err;

	if (nr_flows >= max_flows || !port || !out_port ||
	    (port->flags & PORT_IN_MASK) != PORT_HW_TC || !br || !netif_running(br) ||
	    !netif_carrier_ok(br) || !netif_is_bridge_master(br) || in == out ||
	    !forwarding(in, br) || !forwarding(out, br) || same_switch(port, out_port) ||
	    netdev_port_same_parent_id(in, out))
		return -EINVAL;
	if (br_vlan_enabled(br)) {
		if (!p->out_vid && !(out_port->flags & PORT_VLAN_VALID))
			refresh_bridge_vlans(out_port);
		p->vid = p->out_vid ?: out_port->unique_untagged_vid;
		if (!p->vid || p->vid >= VLAN_N_VID || br_vlan_get_info(out, p->vid, &vinfo) ||
		    !!p->out_vid != !(vinfo.flags & BRIDGE_VLAN_INFO_UNTAGGED))
			return -EINVAL;
	}
	if (is_v4 ? flow_lookup(req->hash, &p->tuple, true) :
		    flow_lookup(req->hash, &p->tuple, false))
		return 0;

	/* Snapshot fdb_gen before FDB verification; re-check after RCU publication. */
	fgen = atomic_read(&fdb_gen);
	if (br_fdb_find_port(br, p->eth.src, p->vid) != in ||
	    br_fdb_find_port(br, p->eth.dst, p->vid) != out)
		return -EINVAL;
	if (!(port->flags & PORT_FT_BOUND)) {
		err = set_block(port, FLOW_BLOCK_BIND);
		if (err)
			return err;
	}
	f = kzalloc(sizeof(*f), GFP_KERNEL);
	if (!f)
		return -ENOMEM;
	f->path = *p;
	f->admit_jiffies = jiffies;
	f->hw_last_seen = f->admit_jiffies;
	f->sw_last_seen = f->admit_jiffies;
	err = install(f, &port->block, out);
	if (err) {
		kfree(f);
		return err;
	}
	admitted++;
	list_add_rcu(&f->list, &installed);
	hash_add_rcu(flows, &f->node, req->hash);
	if (!nr_flows && !stopping)
		queue_delayed_work(wq, &gc_dwork, GC_INTERVAL);
	WRITE_ONCE(nr_flows, nr_flows + 1);

	/* Ensure f is visible to fdb_notify() before checking for concurrent FDB moves. */
	smp_mb();
	if (unlikely(atomic_read(&fdb_gen) != fgen) &&
	    (br_fdb_find_port(br, p->eth.src, p->vid) != in ||
	     br_fdb_find_port(br, p->eth.dst, p->vid) != out))
		drop_flow(f);
	return 0;
}

static void admit_fn(struct work_struct *work)
{
	struct admit_req req;
	unsigned int i;
	bool more = false;
	u32 gen;

	guard(rtnl)();
	guard(mutex)(&state_mutex);
	gen = READ_ONCE(config_gen);
	WRITE_ONCE(admitting, true);
	smp_mb(); /* Publish admitting before snapshotting fdb_gen. */
	for (i = 0; i < ADMIT_RING_SIZE; i++) {
		bool have = false;

		scoped_guard(spinlock_bh, &admit_lock) {
			if (ring_count) {
				req = admit_ring[ring_head];
				ring_head = (ring_head + 1) % ADMIT_RING_SIZE;
				ring_count--;
				have = true;
			}
			more = ring_count != 0;
		}
		if (!have)
			break;
		if (req.gen != gen)
			continue;
		if (admit_one(&req)) {
			rejected++;
			scoped_guard(spinlock_bh, &admit_lock)
				slot_backoff(req.hash, jiffies + REJECT_TIMEOUT);
		}
	}
	WRITE_ONCE(admitting, false);
	if (more && !stopping)
		queue_work(wq, &admit_work);
}

static bool flow_idle(struct br_flow *f)
{
	unsigned long timeout = (unsigned long)READ_ONCE(idle_sec) * HZ;
	unsigned long seen, now, hw;
	struct flow_cls_offload cls = {
		.command = FLOW_CLS_STATS, .cookie = (unsigned long)f,
		.common.protocol = f->path.tuple.basic.n_proto,
		.stats.lastused = f->hw_last_seen,
	};
	int err;

	if (!timeout)
		return false;
	/* Rely on stats.lastused like nf_flow_table; stats.pkts can be zero
	 * (Airoha Wi-Fi / MT7621) or re-counted after HW age-out (OpenWrt 736-04). */
	err = f->cb->cb(TC_SETUP_CLSFLOWER, &cls, f->cb->cb_priv);
	now = jiffies;
	hw = cls.stats.lastused;
	if (!err && time_after(hw, f->hw_last_seen) && time_before_eq(hw, now))
		f->hw_last_seen = hw;
	seen = READ_ONCE(f->sw_last_seen);
	if (time_after(f->hw_last_seen, seen))
		seen = f->hw_last_seen;
	return time_after(now, seen + timeout);
}

static void gc_fn(struct work_struct *work)
{
	struct br_flow *f, *next;

	guard(mutex)(&state_mutex);
	list_for_each_entry_safe(f, next, &installed, list)
		if (READ_ONCE(f->revoked) || (work == &gc_dwork.work && flow_idle(f)))
			drop_flow(f);
	if (work == &gc_dwork.work && nr_flows && !stopping)
		queue_delayed_work(wq, &gc_dwork, GC_INTERVAL);
}

static int fdb_notify(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct switchdev_notifier_fdb_info *info = ptr;
	struct net_device *dev = switchdev_notifier_info_to_dev(ptr), *br;
	struct br_flow *f;
	bool revoked = false;
	int new_port;

	if ((event != SWITCHDEV_FDB_ADD_TO_DEVICE && event != SWITCHDEV_FDB_DEL_TO_DEVICE) ||
	    !net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;
	if (!READ_ONCE(nr_flows) && !READ_ONCE(admitting))
		return NOTIFY_DONE;
	br = netif_is_bridge_master(dev) ? dev : netdev_master_upper_dev_get_rcu(dev);
	if (!br || !netif_is_bridge_master(br))
		return NOTIFY_DONE;

	/* Signal any concurrent admit_one() before scanning installed flows. */
	if (unlikely(READ_ONCE(admitting))) {
		atomic_inc(&fdb_gen);
		smp_mb__after_atomic();
	}

	new_port = event == SWITCHDEV_FDB_ADD_TO_DEVICE ? dev->ifindex : 0;
	list_for_each_entry_rcu(f, &installed, list) {
		if (f->path.br_ifindex != br->ifindex || f->path.vid != info->vid)
			continue;
		if ((f->path.meta.ingress_ifindex != new_port &&
		     ether_addr_equal_unaligned(info->addr, f->path.eth.src)) ||
		    (f->path.out_ifindex != new_port &&
		     ether_addr_equal_unaligned(info->addr, f->path.eth.dst))) {
			if (!READ_ONCE(f->revoked)) {
				WRITE_ONCE(f->revoked, true);
				revoked = true;
			}
		}
	}
	if (revoked)
		queue_work(wq, &gc_work);
	return NOTIFY_DONE;
}

static void invalidate_config(int ifindex, bool drop_vlan_cache)
{
	struct br_offload_port *q;
	int b;

	WRITE_ONCE(config_gen, config_gen + 1);
	if (drop_vlan_cache)
		hash_for_each(ports, b, q, node)
			if (!ifindex || q->ifindex == ifindex || q->br_ifindex == ifindex)
				port_set_flag(q, PORT_VLAN_VALID, false);
	flush_flows(ifindex);
}

static int vlan_notify(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = switchdev_notifier_info_to_dev(ptr);
	struct br_offload_port *p;
	bool drop_vlan = false;

	if (!net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;
	if (event == SWITCHDEV_PORT_ATTR_SET) {
		const struct switchdev_notifier_port_attr_info *ai = ptr;

		switch (ai->attr->id) {
		case SWITCHDEV_ATTR_ID_BRIDGE_VLAN_FILTERING:
		case SWITCHDEV_ATTR_ID_BRIDGE_VLAN_PROTOCOL:
			drop_vlan = true;
			break;
		case SWITCHDEV_ATTR_ID_PORT_MROUTER:
		case SWITCHDEV_ATTR_ID_BRIDGE_MROUTER:
		case SWITCHDEV_ATTR_ID_BRIDGE_MC_DISABLED:
		case SWITCHDEV_ATTR_ID_BRIDGE_AGEING_TIME:
			return NOTIFY_DONE;
		default:
			break;
		}
	} else if (event == SWITCHDEV_PORT_OBJ_ADD || event == SWITCHDEV_PORT_OBJ_DEL) {
		const struct switchdev_notifier_port_obj_info *obj = ptr;

		if (obj->obj->id != SWITCHDEV_OBJ_ID_PORT_VLAN)
			return NOTIFY_DONE;
		drop_vlan = true;
	} else {
		return NOTIFY_DONE;
	}

	guard(mutex)(&state_mutex);
	p = port_get(dev->ifindex);
	if (!p && !netif_is_bridge_master(dev))
		return NOTIFY_DONE;
	invalidate_config(p ? p->ifindex : dev->ifindex,
			  drop_vlan && (p || event == SWITCHDEV_PORT_ATTR_SET));
	return NOTIFY_DONE;
}

static int netdev_notify(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct netdev_notifier_changeupper_info *upper = ptr;
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct br_offload_port *p;
	bool change = event == NETDEV_CHANGEUPPER && netif_is_bridge_master(upper->upper_dev);
	bool features = event == NETDEV_FEAT_CHANGE;

	if (!net_eq(dev_net(dev), &init_net) ||
	    !(change || features || event == NETDEV_UNREGISTER || event == NETDEV_DOWN ||
	      (event == NETDEV_CHANGE && !netif_carrier_ok(dev))))
		return NOTIFY_DONE;

	guard(mutex)(&state_mutex);
	p = port_get(dev->ifindex);
	if (p || netif_is_bridge_master(dev))
		invalidate_config(dev->ifindex, false);
	if (change && upper->linking) {
		add_port(dev);
	} else if (p && (change || event == NETDEV_UNREGISTER)) {
		remove_port(p);
	} else if (p && features) {
		bool hw_tc = tc_can_offload(dev);

		port_set_flag(p, PORT_HW_TC, hw_tc);
		if (!hw_tc && (p->flags & PORT_FT_BOUND))
			set_block(p, FLOW_BLOCK_UNBIND);
		else if (hw_tc)
			port_set_flag(p, PORT_NO_IN, false);
	}
	return NOTIFY_DONE;
}

static struct notifier_block fdb_nb = { .notifier_call = fdb_notify };
static struct notifier_block vlan_nb = { .notifier_call = vlan_notify };
static struct notifier_block netdev_nb = { .notifier_call = netdev_notify };

static int status_show(struct seq_file *s, void *unused)
{
	struct br_offload_port *p;
	struct br_flow *f;
	int b;

	guard(rtnl)();
	guard(mutex)(&state_mutex);
	seq_printf(s, "idle_sec=%u hit_thresh=%u max_flows=%u bridges=%s\n",
		   READ_ONCE(idle_sec), READ_ONCE(hit_thresh), max_flows,
		   bridges && *bridges ? bridges : "*");
	seq_printf(s, "installed=%u admitted=%lu rejected=%lu destroyed=%lu destroy_errors=%lu\n",
		   nr_flows, admitted, rejected, destroyed, destroy_errors);
	hash_for_each(ports, b, p, node) {
		struct net_device *br = device(p->br_ifindex);
		seq_printf(s, "name=%s br=%s u_vid=%u hw_tc=%d ft_bound=%d no_in=%d dirty=%d\n",
			   p->dev->name, br ? br->name : "?", p->unique_untagged_vid,
			   !!(p->flags & PORT_HW_TC), !!(p->flags & PORT_FT_BOUND),
			   !!(p->flags & PORT_NO_IN), !(p->flags & PORT_VLAN_VALID));
	}
	list_for_each_entry(f, &installed, list) {
		struct br_path *path = &f->path;
		struct tuple *t = &path->tuple;
		struct net_device *in_dev = device(path->meta.ingress_ifindex);
		struct net_device *out_dev = device(path->out_ifindex);
		unsigned long seen = READ_ONCE(f->sw_last_seen);

		if (seq_has_overflowed(s))
			break;
		if (time_after(f->hw_last_seen, seen))
			seen = f->hw_last_seen;
		seq_printf(s, "%s->%s vid=%u out_vid=%u %s ",
			   in_dev ? in_dev->name : "?", out_dev ? out_dev->name : "?",
			   path->vid, path->out_vid,
			   t->basic.ip_proto == IPPROTO_TCP ? "tcp" : "udp");
		if (t->basic.n_proto == htons(ETH_P_IP))
			seq_printf(s, "%pI4:%u->%pI4:%u", &t->addr.v4addrs.src, ntohs(t->ports.src),
				   &t->addr.v4addrs.dst, ntohs(t->ports.dst));
		else
			seq_printf(s, "[%pI6c]:%u->[%pI6c]:%u", &t->addr.v6addrs.src,
				   ntohs(t->ports.src), &t->addr.v6addrs.dst, ntohs(t->ports.dst));
		seq_printf(s, " age_s=%lu idle_s=%lu\n",
			   (jiffies - f->admit_jiffies) / HZ, (jiffies - seen) / HZ);
	}
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(status);

static void __exit br_offload_exit(void)
{
	struct br_offload_port *p;
	struct hlist_node *tmp;
	int b;

	debugfs_remove_recursive(debug_dir);
	nf_unregister_net_hook(&init_net, &hook);
	synchronize_net();
	unregister_switchdev_notifier(&fdb_nb);
	unregister_switchdev_blocking_notifier(&vlan_nb);
	unregister_netdevice_notifier(&netdev_nb);
	scoped_guard(spinlock_bh, &admit_lock)
		stopping = true;
	cancel_delayed_work_sync(&gc_dwork);
	flush_workqueue(wq);
	destroy_workqueue(wq);
	scoped_guard(rtnl) {
		guard(mutex)(&state_mutex);
		flush_flows(0);
		hash_for_each_safe(ports, b, tmp, p, node)
			remove_port(p);
	}
	if (IS_ENABLED(CONFIG_NET_TC_SKB_EXT))
		tc_skb_ext_tc_disable();
}

static int __init br_offload_init(void)
{
	struct net_device *dev;
	int err;

	wq = alloc_ordered_workqueue("br_offload", 0);
	if (!wq)
		return -ENOMEM;
	err = register_switchdev_notifier(&fdb_nb);
	if (err)
		goto free_wq;
	err = register_switchdev_blocking_notifier(&vlan_nb);
	if (err)
		goto unregister_fdb;
	err = nf_register_net_hook(&init_net, &hook);
	if (err)
		goto unregister_vlan;
	err = register_netdevice_notifier(&netdev_nb);
	if (err) {
		nf_unregister_net_hook(&init_net, &hook);
		synchronize_net();
		goto unregister_vlan;
	}
	if (IS_ENABLED(CONFIG_NET_TC_SKB_EXT))
		tc_skb_ext_tc_enable();
	scoped_guard(rtnl) {
		guard(mutex)(&state_mutex);
		for_each_netdev(&init_net, dev)
			if (netif_is_bridge_port(dev))
				add_port(dev);
	}
	debug_dir = debugfs_create_dir("br_offload", NULL);
	debugfs_create_file("status", 0444, debug_dir, NULL, &status_fops);
	return 0;
unregister_vlan:
	unregister_switchdev_blocking_notifier(&vlan_nb);
unregister_fdb:
	unregister_switchdev_notifier(&fdb_nb);
free_wq:
	destroy_workqueue(wq);
	return err;
}

module_init(br_offload_init);
module_exit(br_offload_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Linux bridge hardware flow offload");

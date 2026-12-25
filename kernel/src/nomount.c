#include <linux/init.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/namei.h>
#include <linux/cred.h>
#include <linux/sort.h>
#include <linux/xattr.h>
#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <asm/ioctls.h>
#include <linux/security.h>
#include "nomount.h"

/*** Helpers ***/

/** UID gating **/
static bool nm_block_isolated_uids = false;
static DEFINE_STATIC_KEY_FALSE(nm_uid_check_key);

static __always_inline bool nm_uid_check_live(void)
{
    return static_branch_unlikely(&nm_uid_check_key);
}

static inline void nm_uid_check_arm(void)
{
    if (!nm_uid_check_live()) static_branch_enable(&nm_uid_check_key);
}

static inline bool nm_uid_gate_needed(void)
{
    return READ_ONCE(nm_block_isolated_uids) || rcu_access_pointer(nm_uids);
}

static inline void nm_uid_check_disarm(void)
{
    if (nm_uid_check_live() && !nm_uid_gate_needed()) static_branch_disable(&nm_uid_check_key);
}

static __always_inline bool nm_is_isolated_uid_blocked(uid_t target_uid)
{
    if (unlikely(READ_ONCE(nm_block_isolated_uids))) {
        uid_t app_id = target_uid % 100000U;
        return app_id >= 90000U && app_id <= 99999U;
    }
    return false;
}

static __always_inline bool nm_is_uid_blocked_rcu(uid_t target_uid)
{
    struct nm_uid_array *arr;

    if (likely(!nm_uid_check_live())) return false;
    if (nm_is_isolated_uid_blocked(target_uid)) return true;

    if (!(arr = rcu_dereference(nm_uids))) return false;
    if (nm_uid_bloom_test(arr, target_uid)) {
        for (int i = 0; i < arr->count; i++) {
            if (arr->uids[i] == target_uid)
                return true;
        }
    }
    return false;
}

static __always_inline bool nm_is_uid_blocked(uid_t target_uid)
{
    bool blocked;

    if (likely(!nm_uid_check_live())) return false;

    rcu_guard();
    blocked = nm_is_uid_blocked_rcu(target_uid);
    return blocked;
}

/** Node and rule lookup **/
static __always_inline bool nm_child_matches(struct nm_node *node, const char *name, size_t len)
{
    if (unlikely(node->name_len != len)) return false;
    const char *child_name = nm_node_name(node);
    return child_name[0] == name[0] && child_name[len - 1] == name[len - 1] && !memcmp(child_name, name, len);
}

static bool nm_rules_overlap(const struct nm_rule *a, const struct nm_rule *b)
{
    unsigned int lo = max(a->target_uid, b->target_uid), hi = min(a->uid_end, b->uid_end);
    if (lo > hi) return false;
    if (a->deny_start > b->deny_start) swap(a, b);
    if (a->deny_start && a->deny_start <= lo && lo <= a->deny_end) {
        if (a->deny_end >= hi) return false;
        lo = a->deny_end + 1;
    }
    return !(b->deny_start && b->deny_start <= lo && b->deny_end >= hi);
}

static struct nm_rule *nm_select_rule(struct nm_node *node, unsigned int uid)
{
    struct nm_rule_array *arr = rcu_dereference_check(node->rules, lockdep_is_held(&nm_mutex));
    struct nm_rule *fallback = NULL;
    if (!arr) return NULL;
    if (!arr->uid_count) return arr->rules;

    struct nm_rule *r = arr->rules, *end = r + arr->count;
    if (arr->uid_count != arr->count) fallback = r++;
    while (r < end) {
        if (r->target_uid > uid) break;
        if (uid <= r->uid_end) {
            if (r->deny_start && uid >= r->deny_start && uid <= r->deny_end) { r++; continue; }
            return r;
        }
        r++;
    }
    return fallback;
}

static struct nm_node *nm_find_child(struct nm_node *parent, const char *name, size_t len)
{
    struct nm_child_array *children;
    struct nm_child *entries;
    u32 hash, bucket, i;

    if (!parent || !(children = rcu_dereference_check(parent->children, lockdep_is_held(&nm_mutex))))
        return NULL;
    entries = nm_entries(children);
    if (!children->bucket_slots) {
        for (i = 0; i < children->count; i++)
            if (nm_child_matches(entries[i].node, name, len))
                return entries[i].node;
        return NULL;
    }
    hash = nm_name_hash(name, len);
    bucket = nm_child_bucket(children, hash);
    for (i = children->starts[bucket]; i < children->starts[bucket + 1]; i++)
        if (entries[i].hash == hash && nm_child_matches(entries[i].node, name, len))
            return entries[i].node;
    return NULL;
}

static bool nm_resolve_rule_from_node(struct nm_node *node, uid_t fsuid, struct nm_rule_info *out)
{
    struct nm_rule *rule = nm_select_rule(node, fsuid);
    if (!rule) return false;

    out->flags = rule->flags;
    out->v_ino = node->v_ino;
    out->r_path = rule->r_path;
    out->key = (unsigned long)node;
    out->node = (rule->flags & NM_FLAG_WHITEOUT) ? NULL : node;
    if (out->node) atomic_inc(&out->node->refs);
    if (out->r_path.dentry) path_get(&out->r_path);
    return true;
}

static void nm_init_inode_secctx(struct inode *inode, struct inode *r_inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
	struct lsm_context cp = { };
	if (security_inode_getsecctx(r_inode, &cp) || !cp.context) return;
	(void)security_inode_notifysecctx(inode, cp.context, cp.len);
	security_release_secctx(&cp);
#else
	void *ctx = NULL;
	u32 ctxlen = 0;
	if (security_inode_getsecctx(r_inode, &ctx, &ctxlen) || !ctx) return;
	(void)security_inode_notifysecctx(inode, ctx, ctxlen);
	security_release_secctx(ctx, ctxlen);
#endif
}

/** Inode initialization **/
static void nm_init_prealloc_inode(struct inode *inode, struct nm_inode_info *info, unsigned long v_ino)
{
    struct inode *r_inode = info->r_path.dentry ? d_backing_inode(info->r_path.dentry) : NULL;

    if (r_inode) {
        inode->i_mode = nm_visible_mode(r_inode->i_mode);
        inode->i_size = i_size_read(r_inode);
        inode->i_blocks = r_inode->i_blocks;
        inode->i_uid = r_inode->i_uid;
        inode->i_gid = r_inode->i_gid;
        if (info->node && (smp_load_acquire(&info->node->stock_flags) & NM_STOCKF_UG)) {
            inode->i_uid = make_kuid(&init_user_ns, (uid_t)(info->node->stock_ug >> 32));
            inode->i_gid = make_kgid(&init_user_ns, (gid_t)info->node->stock_ug);
        }
        inode->i_rdev = r_inode->i_rdev;
        if (S_ISLNK(r_inode->i_mode)) inode->i_link = r_inode->i_link;
        set_nlink(inode, S_ISDIR(r_inode->i_mode) ? (r_inode->i_nlink ? r_inode->i_nlink : 2) : 1);
        nm_sync_inode_times(inode, r_inode);
        inode->i_mapping = r_inode->i_mapping;
        inode->i_generation = info->erofs ? 0 : r_inode->i_generation;
        inode->i_op = (!S_ISDIR(r_inode->i_mode)) ? &nm_file_iops : &nm_dir_iops;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
        inode->i_fop = S_ISDIR(r_inode->i_mode) ? &nm_dir_fops : ((r_inode->i_fop && r_inode->i_fop->mmap_prepare) ? &nm_file_fops_mmap_prepare : &nm_file_fops);
#else
        inode->i_fop = S_ISDIR(r_inode->i_mode) ? &nm_dir_fops : &nm_file_fops;
#endif
        inode->i_flags |= (r_inode->i_flags & (S_IMMUTABLE | S_SYNC | S_DIRSYNC | S_APPEND | S_VERITY));
        info->direct_ok = nm_is_direct_fs_supported(r_inode->i_sb);
        nm_init_inode_secctx(inode, r_inode);
    } else {
        info->direct_ok = false;
        inode->i_mode = (S_IFDIR | 0755);
        inode->i_size = 4096;
        inode->i_blocks = 8;
        inode->i_uid = GLOBAL_ROOT_UID;
        inode->i_gid = GLOBAL_ROOT_GID;
        set_nlink(inode, 2);
        inode->i_op = &nm_dir_iops;
        inode->i_fop = &nm_dir_fops;
        inode->i_flags |= S_PRIVATE;
    }

    info->r_inode = r_inode;
    inode->i_ino = v_ino;
    inode->i_private = info;
    inode->i_flags |= S_NOATIME | S_NOCMTIME;
    if (!S_ISLNK(inode->i_mode)) inode->i_opflags |= IOP_NOFOLLOW;
}

/** Backing name validation **/
static __always_inline bool nm_backing_name_matches(struct dentry *dentry, struct dentry *parent, const struct qstr *name, unsigned int *hash)
{
    const char *wanted;
    unsigned int len, seq;
    bool valid;

    rcu_read_lock();
    wanted = READ_ONCE(name->name);
    len = READ_ONCE(name->len);
    seq = raw_seqcount_begin(&dentry->d_seq);
    valid = READ_ONCE(dentry->d_parent) == parent && !d_unlinked(dentry) &&
            READ_ONCE(dentry->d_name.len) == len && !memcmp(READ_ONCE(dentry->d_name.name), wanted, len);
    *hash = READ_ONCE(dentry->d_name.hash);
    if (read_seqcount_retry(&dentry->d_seq, seq)) valid = false;
    rcu_read_unlock();
    return valid;
}

/** Inode attribute helpers **/
static bool nm_inode_matches_attrs(struct inode *inode, struct inode *r_inode)
{
    return !r_inode || nm_inode_is_new(inode) || (inode->i_mode == nm_visible_mode(r_inode->i_mode) && uid_eq(inode->i_uid, r_inode->i_uid) && gid_eq(inode->i_gid, r_inode->i_gid));
}

static bool nm_inode_matches_binding(struct inode *inode, const struct path *path, const void *node, bool opaque)
{
    struct nm_inode_info *info = READ_ONCE(inode->i_private);

    if (!info || info->node != node || !path_equal(&info->r_path, path) || (node && info->opaque != opaque))
        return false;
    return nm_inode_matches_attrs(inode, info->r_inode);
}

static bool nm_binding_matches_rule(struct inode *inode, const struct nm_rule *rule)
{
    struct nm_inode_info *info = READ_ONCE(inode->i_private);
    struct dentry *d, *rd;
    struct inode *r_inode;

    if (unlikely(!info || info->backing_child || inode->i_op != &nm_file_iops || info->opaque))
        return false;
    if (unlikely(!(r_inode = READ_ONCE(info->r_inode)) || !r_inode->i_nlink || !(d = READ_ONCE(info->r_path.dentry))))
        return false;
    if (likely(d == READ_ONCE(rule->r_path.dentry)))
        return true;
    if (unlikely(!(rd = READ_ONCE(rule->r_path.dentry)) || d->d_parent != rd->d_parent ||
              d->d_name.len != rd->d_name.len || memcmp(d->d_name.name, rd->d_name.name, rd->d_name.len)))
        return false;
    return nm_inode_matches_attrs(inode, r_inode);
}

/** RCU node/inode lifecycle **/
static atomic_t nm_node_rcu_pending = ATOMIC_INIT(0);

static void nm_node_rcu_free(struct rcu_head *head)
{
    struct nm_node *node = container_of(head, struct nm_node, rcu);
    kfree(rcu_dereference_raw(node->children));
    nm_node_put(node->parent);
    kfree(node);
    atomic_dec(&nm_node_rcu_pending);
}

static void nm_node_put(struct nm_node *node)
{
    if (node && atomic_dec_and_test(&node->refs)) {
        atomic_inc(&nm_node_rcu_pending);
        call_rcu(&node->rcu, nm_node_rcu_free);
    }
}

static inline void nm_destroy_virtual_inode(struct inode *inode)
{
    struct nm_inode_info *info = READ_ONCE(inode->i_private);
    if (!info) return;

    WRITE_ONCE(inode->i_private, NULL);
    nm_node_put(info->node);
    if (info->r_path.dentry) path_put(&info->r_path);
    kfree_rcu(info, rcu);
}

static inline struct nm_dir_ops *nm_get_dir_ops(struct inode *inode)
{
    struct nm_dir_ops *ops = nm_get_nm_iop(smp_load_acquire(&inode->i_op));
    return ops ? ops : nm_get_nm_fop(smp_load_acquire(&inode->i_fop));
}

static inline void nm_destroy_hijacked_inode(struct inode *inode)
{
    struct nm_dir_ops *ops = nm_get_dir_ops(inode);
    struct nm_node *node;

    if (!ops || !(node = xchg(&ops->node, NULL))) return;

    if (inode->i_op == &ops->fake_iop) smp_store_release(&inode->i_op, ops->orig_iop);
    if (inode->i_fop == &ops->fake_fop) smp_store_release(&inode->i_fop, ops->orig_fop);
    nm_node_put(node);
    kfree_rcu(ops, rcu);
}

/** Dentry revalidation **/
static __always_inline int nm_revalidate_backing_child(struct inode *parent_inode, struct inode *inode,
                                       const struct qstr *name, struct dentry *dentry,
                                       struct nm_inode_info *info, unsigned int flags)
{
    struct nm_inode_info *pinfo = READ_ONCE(parent_inode->i_private);
    struct inode *b_dir = pinfo ? pinfo->r_inode : NULL;
    struct dentry *backing_parent, *pinned, *backing;
    int mask = MAY_EXEC, ret;
    unsigned int hash;
    bool valid;

    if (!b_dir) return nm_drop_dentry(dentry, flags);
    backing_parent = pinfo->r_path.dentry;
    if (READ_ONCE(backing_parent->d_flags) & (DCACHE_OP_HASH | DCACHE_OP_COMPARE))
        goto slow_lookup;

    if (flags & LOOKUP_RCU) mask |= MAY_NOT_BLOCK;
    if ((ret = nm_inode_permission(b_dir, mask))) return (flags & LOOKUP_RCU) ? -ECHILD : ret;

    if (!(pinned = READ_ONCE(info->r_path.dentry)) || !nm_backing_name_matches(pinned, backing_parent, name, &hash))
        goto slow_lookup;

    ret = 1;
    if (unlikely(READ_ONCE(pinned->d_flags) & DCACHE_OP_REVALIDATE)) {
        const struct dentry_operations *dops = READ_ONCE(pinned->d_op);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
        ret = nm_call_orig_revalidate(dops, b_dir,
            &(struct qstr){ .name = name->name, .len = name->len, .hash = hash },
            pinned, flags & LOOKUP_RCU);
#else
        ret = nm_call_orig_revalidate(dops, b_dir, name, pinned, flags & LOOKUP_RCU);
#endif
    }
    if (ret > 0) {
        if (pinned != READ_ONCE(info->r_path.dentry)) goto slow_lookup;
        valid = d_is_positive(pinned) && nm_inode_matches_attrs(inode, info->r_inode);
        return valid ? 1 : nm_drop_dentry(dentry, flags);
    }
    if (flags & LOOKUP_RCU) return -ECHILD;
    if (ret < 0) return ret;
    d_invalidate(pinned);

slow_lookup:
    if (flags & LOOKUP_RCU) return -ECHILD;
    backing = nm_lookup_one_len_unlocked(name->name, backing_parent, name->len);
    if (IS_ERR(backing)) return PTR_ERR(backing);
    valid = backing == READ_ONCE(info->r_path.dentry) && d_is_positive(backing) && nm_inode_matches_attrs(inode, info->r_inode);
    dput(backing);
    return valid ? 1 : nm_drop_dentry(dentry, flags);
}

static int nm_d_revalidate_common(struct inode *parent_inode, const struct qstr *name, struct dentry *dentry, unsigned int flags)
{
    struct nm_node *parent_node = NULL;
    struct inode *inode = READ_ONCE(dentry->d_inode);
    struct nm_dir_ops *iop = NULL;
    struct nm_rule *rule = NULL;
    bool has_rule = false, whiteout = false, match_rule = false, uid_blocked = false;
    uid_t fsuid;

    if (unlikely(!parent_inode)) return 1;
    if ((flags & LOOKUP_RENAME_TARGET) && inode && nm_inode_is_virtual(inode))
        return (flags & LOOKUP_RCU) ? -ECHILD : -EPERM;

    rcu_read_lock();
    const struct inode_operations *parent_iop = rcu_dereference(parent_inode->i_op);
    if (parent_iop == &nm_dir_iops) {
        struct nm_inode_info *pinfo = rcu_dereference(parent_inode->i_private);
        parent_node = pinfo ? pinfo->node : NULL;
    } else if ((iop = nm_get_nm_iop(parent_iop))) {
        parent_node = rcu_dereference(iop->node);
    }

    struct nm_inode_info *bound = inode && nm_inode_is_virtual(inode) ? rcu_dereference(inode->i_private) : NULL;
    if (unlikely(!bound && (!parent_node || !rcu_access_pointer(parent_node->children)))) {
        rcu_read_unlock();
        return nm_call_orig_revalidate(nm_get_orig_dops(iop), parent_inode, name, dentry, flags);
    }

    struct nm_node *node = bound ? bound->node : NULL;
    if (!node || READ_ONCE(node->parent) != parent_node || !nm_child_matches(node, name->name, name->len) || !rcu_access_pointer(node->rules))
        node = (parent_node && rcu_access_pointer(parent_node->children)) ? nm_find_child(parent_node, name->name, name->len) : NULL;
    if (node) {
        struct nm_rule_array *arr = rcu_dereference(node->rules);
        if (likely(!nm_uid_check_live()) && arr && !arr->uid_count) rule = arr->rules;
        else if (!(uid_blocked = nm_is_uid_blocked_rcu((fsuid = current_fsuid().val)))) rule = nm_select_rule(node, fsuid);
        if (rule) {
            has_rule = true;
            if (rule->flags & NM_FLAG_WHITEOUT) whiteout = true;
            else if (inode && nm_inode_is_virtual(inode)) {
                if (rule->flags & NM_FLAG_IS_DIR) match_rule = nm_inode_matches_binding(inode, &rule->r_path, node, rule->flags & NM_FLAG_OPAQUE);
                else match_rule = nm_binding_matches_rule(inode, rule);
            }
        }
    }
    rcu_read_unlock();

    if ((whiteout && !inode) || match_rule) return 1;
    if (inode && nm_inode_is_virtual(inode)) {
        if (!has_rule && bound && bound->backing_child)
            return nm_revalidate_backing_child(parent_inode, inode, name, dentry, bound, flags);
        return nm_drop_dentry(dentry, flags);
    }

    if (has_rule)
        return nm_drop_dentry(dentry, flags);
    return nm_call_orig_revalidate(nm_get_orig_dops(iop), parent_inode, name, dentry, flags);
}


/** Inode cache **/
static int nm_cached_inode_set(struct inode *inode, void *data) { return 0; }
static int nm_cached_inode_test(struct inode *inode, void *data)
{
    struct nm_rule_info *rule = data;
    return nm_inode_is_virtual(inode) && nm_inode_matches_binding(inode, &rule->r_path, rule->node, rule->flags & NM_FLAG_OPAQUE);
}

/** Path rebinding **/
static int nm_rebind_path(struct nm_rule_info *rule_info)
{
    struct dentry *dentry = rule_info->r_path.dentry;
    struct inode *old_inode = READ_ONCE(dentry->d_inode), *new_inode;
    struct dentry *parent, *new;
    umode_t mode;
    const char *name;
    unsigned seq;
    u16 len;

    if (old_inode && old_inode->i_nlink) return 0;

    if (old_inode) mode = old_inode->i_mode & S_IFMT;
    else if (rule_info->flags & NM_FLAG_WHITEOUT) return -ENOENT;
    else if (rule_info->flags & NM_FLAG_IS_DIR) mode = S_IFDIR;
    else mode = S_IFREG;

    for (;;) {
        seq = raw_seqcount_begin(&dentry->d_seq);
        parent = dget_parent(dentry);
        name = dentry->d_name.name;
        len = dentry->d_name.len;
        if (!read_seqcount_retry(&dentry->d_seq, seq)) break;
        dput(parent);
    }

    if (!d_backing_inode(parent)) {
        dput(parent);
        return -ENOENT;
    }

    new = nm_lookup_one_len_unlocked(name, parent, len);
    dput(parent);
    if (IS_ERR(new)) return PTR_ERR(new);

    new_inode = d_backing_inode(new);
    if (!d_is_positive(new) || new->d_sb != dentry->d_sb || !new_inode || nm_inode_is_virtual(new_inode)
        || d_mountpoint(new) || ((new_inode->i_mode ^ mode) & S_IFMT)) {
        dput(new);
        return -ENOENT;
    }

    dput(rule_info->r_path.dentry);
    rule_info->r_path.dentry = new;
    return 0;
}

/** Rule materialization **/
static struct dentry *nm_materialize_rule(struct inode *dir, struct dentry *dentry, struct nm_rule_info *rule_info, unsigned int flags)
{
    struct nm_inode_info *info = NULL;
    struct inode *inode;
    struct dentry *res = ERR_PTR(rule_info->backing_child ? -ENOMEM : -ENODATA);

    if (rule_info->flags & NM_FLAG_WHITEOUT) goto negative_dentry;
    if (flags & LOOKUP_RENAME_TARGET) { res = ERR_PTR(-EPERM); goto out; }
    if (rule_info->r_path.dentry && !rule_info->backing_child) {
        int err = nm_rebind_path(rule_info);
        if (err == -ENOENT) goto negative_dentry;
        if (err) { res = ERR_PTR(err); goto out; }
    }

    inode = iget5_locked(dir->i_sb, rule_info->key, nm_cached_inode_test, nm_cached_inode_set, rule_info);
    if (!inode) goto out;

    if (nm_inode_is_new(inode)) {
        if (!(info = kmalloc(sizeof(*info), GFP_KERNEL))) { iget_failed(inode); goto out; }
        *info = (struct nm_inode_info){
            .r_path = rule_info->r_path, .node = rule_info->node,
            .opaque = rule_info->flags & NM_FLAG_OPAQUE,
            .backing_child = rule_info->backing_child,
            .erofs = nm_is_erofs_sb(dir->i_sb),
        };
        nm_init_prealloc_inode(inode, info, rule_info->v_ino);
        unlock_new_inode(inode);
    }
    res = d_splice_alias(inode, dentry);
    if (!IS_ERR(res))
        nm_hijack_dentry_ops(dir, res ? res : dentry, true);
    if (info) return res;
    goto out;

negative_dentry:
    nm_hijack_dentry_ops(dir, dentry, true);
    d_drop(dentry);
    res = NULL;
out:
    nm_node_put(rule_info->node);
    if (rule_info->r_path.dentry) path_put(&rule_info->r_path);
    return res;
}

/** Iterate / Readdir **/
static inline bool nm_node_needs_proxy(struct nm_node *node, struct nm_rule_array *rules);

struct nm_proxy_target {
    struct nm_node *node;
    const char *name;
    u8 len;
};

#define NM_CURSOR_MAGIC 0x4E4D4343U /* "NMCC" */
#define NM_CUR_DEDUPE   (1 << 0)
#define NM_CUR_VIEW     (1 << 1)
#define NM_CUR_OPAQUE   (1 << 2)
struct nm_dir_cursor {
    u32 magic;
    s32 index;
    void *orig_priv;
    struct nm_dir_snap *snap;
    u32 blk_base;
    u16 inblk;
    u16 names;
    u8 flags;
};

struct nm_snap_layout {
    u32 blk_base;
    u16 inblk;
    u16 names;
};

static inline u32 nm_snap_pack_peek(const struct nm_snap_layout *l, u32 bsz, u32 len)
{
    if (l->inblk && (u32)l->inblk * 12 + l->names + 12 + len > bsz)
        return l->blk_base + bsz;
    return l->blk_base + (u32)l->inblk * 12;
}

static inline void nm_snap_pack_commit(struct nm_snap_layout *l, u32 bsz, u32 len)
{
    if (l->inblk && (u32)l->inblk * 12 + l->names + 12 + len > bsz) {
        l->blk_base += bsz;
        l->inblk = 0;
        l->names = 0;
    }
    l->inblk++;
    l->names += (u16)len;
}

static inline u32 nm_snap_layout_final(const struct nm_snap_layout *l)
{
    return l->blk_base + (u32)l->inblk * 12 + l->names;
}

static void nm_snap_put(struct nm_dir_snap *snap);

static inline struct nm_dir_cursor *nm_dir_cursor_of(struct file *file)
{
    struct nm_dir_cursor *cur = file->private_data;
    return (cur && (uintptr_t)cur >= TASK_SIZE && !((uintptr_t)cur & 3) &&
            cur->magic == NM_CURSOR_MAGIC) ? cur : NULL;
}

static struct nm_dir_cursor *nm_dir_cursor_new(struct file *file, s32 index, bool dedupe, struct nm_dir_snap *snap)
{
    struct nm_dir_cursor *cur = nm_dir_cursor_of(file);
    if (cur || !(cur = kmalloc(sizeof(*cur), GFP_KERNEL))) return cur;
    memset(cur, 0, sizeof(*cur));
    cur->magic = NM_CURSOR_MAGIC;
    cur->index = index;
    cur->orig_priv = file->private_data;
    if (snap) atomic_inc(&snap->refs);
    cur->snap = snap;
    if (dedupe) cur->flags |= NM_CUR_DEDUPE;
    file->private_data = cur;
    return cur;
}

static inline void nm_dir_cursor_drop(struct file *file, struct nm_dir_cursor *cur)
{
    file->private_data = cur->orig_priv;
    if (cur->snap) nm_snap_put(cur->snap);
    kfree(cur);
}

static s32 nm_snap_layout_seek(struct nm_dir_snap *snap, loff_t cookie, uid_t fsuid,
                               bool view, bool opaque, bool blocked, struct nm_dir_cursor *cur);
static u32 nm_snap_walk_final(struct nm_dir_snap *snap, uid_t fsuid, bool view, bool opaque, bool blocked);

static inline void nm_snap_cursor_store_layout(struct nm_dir_cursor *cur, const struct nm_snap_layout *l)
{
    cur->blk_base = l->blk_base;
    cur->inblk = l->inblk;
    cur->names = l->names;
}

static inline void nm_snap_cursor_load_layout(const struct nm_dir_cursor *cur, struct nm_snap_layout *l)
{
    l->blk_base = cur->blk_base;
    l->inblk = cur->inblk;
    l->names = cur->names;
}

static inline void nm_dir_cursor_set_pos(struct file *file, loff_t offset)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    file->f_version = 0;
#endif
    file->f_pos = offset;
}

static loff_t nm_dir_cursor_llseek(struct file *file, loff_t offset, int whence, loff_t (*orig_llseek)(struct file *, loff_t, int))
{
    struct nm_dir_cursor *cur = nm_dir_cursor_of(file);
    if (cur) {
        if (cur->snap) {
            uid_t fsuid = current_fsuid().val;
            bool view = !!(cur->flags & NM_CUR_VIEW);
            bool opaque = !!(cur->flags & NM_CUR_OPAQUE);
            bool blocked = nm_is_uid_blocked(fsuid);
            loff_t target;

            if (whence == SEEK_CUR && !offset)
                return file->f_pos;
            if (whence == SEEK_CUR) {
                target = file->f_pos + offset;
                if ((offset > 0 && target < file->f_pos) || (offset < 0 && target > file->f_pos))
                    return -EINVAL;
            } else if (whence == SEEK_SET) {
                target = offset;
            } else if (whence == SEEK_END) {
                u32 fin = nm_snap_walk_final(cur->snap, fsuid, view, opaque, blocked);

                if (offset > 0 && (u64)offset > (u64)LLONG_MAX - fin)
                    return -EINVAL;
                target = (loff_t)fin + offset;
                if (target < 0) return -EINVAL;
                if (offset > 0) {
                    nm_snap_layout_seek(cur->snap, (loff_t)LLONG_MAX, fsuid, view, opaque, blocked, cur);
                    nm_dir_cursor_set_pos(file, target);
                    return target;
                }
            } else {
                nm_dir_cursor_drop(file, cur);
                return orig_llseek(file, offset, whence);
            }
            if (target < 0) return -EINVAL;
            nm_snap_layout_seek(cur->snap, target, fsuid, view, opaque, blocked, cur);
            nm_dir_cursor_set_pos(file, target);
            return target;
        }
        if (cur->index >= 0) {
            if (whence == SEEK_CUR && !offset) return (loff_t)cur->index + 1;
            if (whence == SEEK_SET && offset > 0 && offset <= INT_MAX) {
                cur->index = (s32)offset - 1;
                nm_dir_cursor_set_pos(file, offset);
                return offset;
            }
        }
        nm_dir_cursor_drop(file, cur);
    }
    return orig_llseek(file, offset, whence);
}

struct nm_proxy_ctx {
    struct dir_context ctx;
    struct dir_context *orig_ctx;
    struct nm_node *dir_node;
    union {
        struct nm_proxy_target fast;
        struct nm_proxy_target *targets;
    };
    int nr_targets;
    bool many;
    uid_t fsuid;
    bool stopped;
    bool native_view;
};

static bool nm_rule_needs_readdir(struct nm_node *node, struct nm_rule *rule)
{
    struct inode *i = rule->r_path.dentry ? d_backing_inode(rule->r_path.dentry) : NULL;
    if (rule->flags & NM_FLAG_WHITEOUT)
        return !(node->flags & NM_NODE_STOCK_ABSENT);
    return !(node->flags & NM_NODE_NATIVE_FILE) || rule->flags || !i || !S_ISREG(i->i_mode);
}

static int nm_dir_delta(struct nm_node *dir, uid_t uid, bool native_view, bool opaque)
{
    struct nm_child_array *a;
    int delta = 0;
    u32 i;

    a = rcu_dereference(dir->children);
    if (!a) return 0;
    for (i = 0; i < (u32)a->count; i++) {
        struct nm_node *c = nm_entries(a)[i].node;
        struct nm_rule *r = nm_select_rule(c, uid);
        bool stock_dir, vdir;

        if (!r) continue;
        stock_dir = (c->flags & NM_NODE_STOCK_EXISTS) && c->stock_dtype == DT_DIR;
        vdir = !(r->flags & NM_FLAG_WHITEOUT) && r->d_type == DT_DIR &&
               (!native_view || nm_rule_needs_readdir(c, r));
        if (opaque) {
            if (vdir) delta++;
        } else {
            delta += (int)vdir - (int)stock_dir;
        }
    }
    return delta;
}

static void nm_apply_dir_nlink(struct kstat *stat, struct nm_node *node, uid_t fsuid, bool native_view)
{
    bool opaque = false;
    int base;

    rcu_read_lock();
    if (nm_is_uid_blocked_rcu(fsuid)) {
        rcu_read_unlock();
        return;
    }
    {
        struct nm_rule *self = nm_select_rule(node, fsuid);

        opaque = self && (self->flags & NM_FLAG_OPAQUE);
    }
    base = opaque ? 2 : (int)stat->nlink;
    {
        int n = base + nm_dir_delta(node, fsuid, native_view, opaque);

        stat->nlink = n < 2 ? 2 : (u32)n;
    }
    rcu_read_unlock();
}

static inline void nm_nlink_from_delta(struct kstat *stat, bool opaque, s32 delta)
{
    int base = opaque ? 2 : (int)stat->nlink;
    int n = base + delta;

    stat->nlink = n < 2 ? 2 : (u32)n;
}

#define NM_SNAP_MAX_ENTRIES 4096
#define NM_SNAP_MAX_BYTES (256U * 1024U)
#define NM_SNAP_GLOBAL_MAX (4U * 1024U * 1024U)

static atomic_long_t nm_snap_bytes;
static atomic_t nm_child_gen_ctr = ATOMIC_INIT(0);
static u32 nm_view_epoch = 1;

static inline void nm_view_epoch_bump(void)
{
    smp_store_release(&nm_view_epoch, READ_ONCE(nm_view_epoch) + 1);
}

static inline u32 nm_view_epoch_load(void)
{
    return smp_load_acquire(&nm_view_epoch);
}

static inline struct nm_node **nm_snap_kids(struct nm_dir_snap *snap);

static void nm_snap_free_rcu(struct rcu_head *rcu)
{
    struct nm_dir_snap *snap = container_of(rcu, struct nm_dir_snap, rcu);
    struct nm_node **kids = nm_snap_kids(snap);
    u32 i;

    atomic_long_sub(snap->bytes, &nm_snap_bytes);
    for (i = 0; i < snap->nchild; i++) nm_node_put(kids[i]);
    kfree(snap);
}

static void nm_snap_put(struct nm_dir_snap *snap)
{
    if (snap && atomic_dec_and_test(&snap->refs))
        call_rcu(&snap->rcu, nm_snap_free_rcu);
}

static inline struct nm_node **nm_snap_kids(struct nm_dir_snap *snap)
{
    return (struct nm_node **)(snap->entries + snap->cap);
}

static inline char *nm_snap_pool(struct nm_dir_snap *snap)
{
    return (char *)nm_snap_kids(snap) + snap->nchild * sizeof(struct nm_node *);
}

static struct nm_dir_snap *nm_snap_acquire(struct nm_node *node)
{
    struct nm_dir_snap *s;
    struct nm_child_array *ch;

    rcu_read_lock();
    s = rcu_dereference(node->snap);
    ch = rcu_dereference(node->children);
    if (s && ch && s->child_gen == READ_ONCE(ch->gen) &&
        atomic_inc_not_zero(&s->refs)) {
        rcu_read_unlock();
        return s;
    }
    rcu_read_unlock();
    return NULL;
}

struct nm_snap_vis {
    bool emit;
    bool virt;
    const char *name;
    u32 len;
    u64 ino;
    u8 dtype;
    struct nm_node *child;
};

static void nm_snap_classify(struct nm_dir_snap *snap, u32 i, uid_t fsuid, bool native_view,
                             bool opaque, bool uid_blocked, struct nm_snap_vis *v)
{
    struct nm_snap_ent *e = &snap->entries[i];
    struct nm_node **kids = nm_snap_kids(snap);
    struct nm_node *child = NM_SNAP_IDX(e) != NM_SNAP_NO_CHILD ? kids[NM_SNAP_IDX(e)] : NULL;
    u32 kind = NM_SNAP_KIND(e);
    bool emit_native = false, emit_virtual = false;

    memset(v, 0, sizeof(*v));
    v->child = child;
    if (kind == NM_SNAP_KIND_DOT || !child) {
        emit_native = true;
    } else {
        bool has_rule = false, whiteout = false, need = false;
        u8 rc_dtype = DT_UNKNOWN;

        rcu_guard();
        {
            struct nm_rule *rule = nm_select_rule(child, fsuid);

            if (rule && !uid_blocked) {
                whiteout = !!(rule->flags & NM_FLAG_WHITEOUT);
                need = !native_view || nm_rule_needs_readdir(child, rule);
                rc_dtype = rule->d_type;
                has_rule = true;
            }
        }
        if (uid_blocked || !has_rule) {
            emit_native = kind != NM_SNAP_KIND_VIRTUAL;
        } else if (whiteout) {
            emit_native = false;
        } else if (need) {
            if (kind == NM_SNAP_KIND_BOTH &&
                (child->flags & NM_NODE_STOCK_EXISTS) &&
                child->v_ino == child->stock_ino) {
                emit_native = true;
                v->ino = child->stock_ino;
                v->virt = false;
            } else {
                emit_virtual = true;
                v->dtype = rc_dtype;
                v->ino = child->v_ino;
                v->virt = true;
            }
        } else {
            emit_native = kind != NM_SNAP_KIND_VIRTUAL;
        }
    }
    if (opaque && kind != NM_SNAP_KIND_DOT)
        emit_native = false;
    v->emit = emit_native || emit_virtual;
    if (emit_virtual) {
        v->name = nm_node_name(child);
        v->len = child->name_len;
    } else if (emit_native) {
        v->name = nm_snap_pool(snap) + e->name_off;
        v->len = e->len;
        if (!v->ino) v->ino = e->ino;
        if (!v->dtype) v->dtype = e->dtype;
    }
}

static u32 nm_snap_walk_final(struct nm_dir_snap *snap, uid_t fsuid, bool view, bool opaque, bool blocked)
{
    struct nm_snap_layout l = { 0 };
    struct nm_snap_vis v;
    u32 i;

    for (i = 0; i < snap->count; i++) {
        nm_snap_classify(snap, i, fsuid, view, opaque, blocked, &v);
        if (v.emit)
            nm_snap_pack_commit(&l, snap->bsz, v.len);
    }
    return nm_snap_layout_final(&l);
}

static s32 nm_snap_layout_seek(struct nm_dir_snap *snap, loff_t cookie, uid_t fsuid,
                               bool view, bool opaque, bool blocked, struct nm_dir_cursor *cur)
{
    struct nm_snap_layout l = { 0 };
    struct nm_snap_vis v;
    u32 i;

    for (i = 0; i < snap->count; i++) {
        nm_snap_classify(snap, i, fsuid, view, opaque, blocked, &v);
        if (!v.emit)
            continue;
        if ((loff_t)nm_snap_pack_peek(&l, snap->bsz, v.len) >= cookie) {
            cur->index = (s32)i - 1;
            nm_snap_cursor_store_layout(cur, &l);
            return cur->index;
        }
        nm_snap_pack_commit(&l, snap->bsz, v.len);
    }
    cur->index = snap->count ? (s32)snap->count - 1 : -1;
    nm_snap_cursor_store_layout(cur, &l);
    return cur->index;
}

static inline u32 nm_snap_w_pack(u32 epoch, bool view, bool opaque, bool blocked)
{
    return ((epoch & 0x1FFFFFFFu) << 3) | (view ? 1u : 0u) | (opaque ? 2u : 0u) |
           (blocked ? 4u : 0u);
}

static bool nm_snap_cache_hit(struct nm_dir_snap *snap, u32 w, uid_t fsuid,
                              u32 *fin_out, s32 *delta_out)
{
    bool hit = false;
    int i;

    spin_lock(&snap->cache_lock);
    for (i = 0; i < NM_SNAP_CACHE_N; i++) {
        struct nm_snap_cache *c = &snap->cache[i];

        if (c->w == w && c->uid == fsuid) {
            *fin_out = c->final_flags;
            if (delta_out)
                *delta_out = c->delta;
            hit = true;
            break;
        }
    }
    spin_unlock(&snap->cache_lock);
    return hit;
}

static void nm_snap_cache_store(struct nm_node *node, struct nm_dir_snap *snap, u32 epoch_snap,
                                u32 w, uid_t fsuid, u32 fin, s32 delta)
{
    struct nm_child_array *ch;
    struct nm_snap_cache *c;

    if (!w || nm_view_epoch_load() != epoch_snap)
        return;
    rcu_read_lock();
    ch = rcu_dereference(node->children);
    if (!ch || READ_ONCE(ch->gen) != snap->child_gen) {
        rcu_read_unlock();
        return;
    }
    rcu_read_unlock();
    c = &snap->cache[(fsuid ^ (w >> 3)) & (NM_SNAP_CACHE_N - 1)];
    spin_lock(&snap->cache_lock);
    if (nm_view_epoch_load() == epoch_snap) {
        c->final_flags = fin;
        c->delta = delta;
        c->uid = fsuid;
        c->w = w;
    }
    spin_unlock(&snap->cache_lock);
}

static void nm_snap_sample(struct nm_node *node, struct nm_dir_snap *snap, uid_t fsuid, bool view,
                           bool opaque, bool blocked, u32 *fin_out, s32 *delta_out)
{
    u32 epoch_snap = nm_view_epoch_load();
    bool cacheable = (epoch_snap & 0x1FFFFFFFu) != 0;
    u32 w = nm_snap_w_pack(epoch_snap, view, opaque, blocked);
    u32 fin;
    s32 delta = 0;

    if (cacheable && nm_snap_cache_hit(snap, w, fsuid, fin_out, delta_out))
        return;
    fin = nm_snap_walk_final(snap, fsuid, view, opaque, blocked);
    if (!blocked && delta_out) {
        rcu_read_lock();
        delta = nm_dir_delta(node, fsuid, view, opaque);
        rcu_read_unlock();
    }
    *fin_out = fin;
    if (delta_out)
        *delta_out = delta;
    if (cacheable)
        nm_snap_cache_store(node, snap, epoch_snap, w, fsuid, fin, delta);
}

struct nm_snap_vtmp {
    const char *name;
    struct nm_node *child;
    u32 len;
};

static int nm_snap_name_cmp(const char *a, u32 alen, const char *b, u32 blen)
{
    u32 ml = min(alen, blen);
    int c = memcmp(a, b, ml);

    return c ? c : (int)alen - (int)blen;
}

static int nm_snap_vtmp_cmp(const void *a, const void *b)
{
    const struct nm_snap_vtmp *x = a, *y = b;

    return nm_snap_name_cmp(x->name, x->len, y->name, y->len);
}

struct nm_snap_collect {
    struct dir_context ctx;
    int pass;
    u32 count;
    u64 pool_bytes;
    char prev[NAME_MAX + 1];
    u32 prev_len;
    bool bad;
    bool permanent;
    struct nm_dir_snap *snap;
    struct nm_snap_vtmp *vt;
    u32 nvirt;
    u32 vi;
    u32 wi;
    u32 side_count;
    u32 pool_off;
};

static void nm_snap_put_virtual(struct nm_snap_collect *c, u32 v)
{
    struct nm_dir_snap *snap = c->snap;
    struct nm_node **kids = nm_snap_kids(snap);
    struct nm_snap_ent *e;

    if (c->wi >= snap->cap || c->side_count >= snap->nchild) {
        c->bad = c->permanent = true;
        return;
    }
    e = &snap->entries[c->wi++];
    e->ino = c->vt[v].child->v_ino;
    e->name_off = 0;
    e->len = (u8)c->vt[v].len;
    e->dtype = DT_UNKNOWN;
    e->child_idx = (NM_SNAP_KIND_VIRTUAL << 14) | c->side_count;
    kids[c->side_count++] = c->vt[v].child;
}

static NM_ACTOR_RET nm_snap_collect_actor(struct dir_context *ctx, const char *name, int namelen, loff_t offset, u64 ino, unsigned int d_type)
{
    struct nm_snap_collect *c = container_of(ctx, struct nm_snap_collect, ctx);

    (void)offset;
    if (c->bad) return NM_ACTOR_CONTINUE;
    if (namelen <= 0 || namelen > NAME_MAX) {
        c->bad = c->permanent = true;
        return !NM_ACTOR_CONTINUE;
    }
    if (c->pass == 1) {
        if (c->count >= NM_SNAP_MAX_ENTRIES) {
            c->bad = c->permanent = true;
            return !NM_ACTOR_CONTINUE;
        }
        if (c->count && nm_snap_name_cmp(c->prev, c->prev_len, name, namelen) >= 0) {
            c->bad = c->permanent = true;
            return !NM_ACTOR_CONTINUE;
        }
        memcpy(c->prev, name, namelen);
        c->prev[namelen] = '\0';
        c->prev_len = namelen;
        c->count++;
        c->pool_bytes += namelen;
        return NM_ACTOR_CONTINUE;
    }
    {
        struct nm_dir_snap *snap = c->snap;
        struct nm_node **kids = nm_snap_kids(snap);
        char *pool = nm_snap_pool(snap);
        bool isdot = (namelen == 1 && name[0] == '.') ||
                     (namelen == 2 && name[0] == '.' && name[1] == '.');
        struct nm_snap_ent *e;
        struct nm_node *child = NULL;

        if (c->wi >= snap->cap) {
            c->bad = c->permanent = true;
            return !NM_ACTOR_CONTINUE;
        }
        while (c->vi < c->nvirt &&
               nm_snap_name_cmp(c->vt[c->vi].name, c->vt[c->vi].len, name, namelen) < 0)
            nm_snap_put_virtual(c, c->vi++);
        if (c->vi < c->nvirt &&
            nm_snap_name_cmp(c->vt[c->vi].name, c->vt[c->vi].len, name, namelen) == 0) {
            child = c->vt[c->vi].child;
            c->vi++;
        }
        e = &snap->entries[c->wi++];
        e->ino = child ? child->v_ino : ino;
        e->name_off = c->pool_off;
        memcpy(pool + c->pool_off, name, namelen);
        c->pool_off += namelen;
        e->len = (u8)namelen;
        e->dtype = (u8)d_type;
        if (isdot)
            e->child_idx = (NM_SNAP_KIND_DOT << 14) | NM_SNAP_NO_CHILD;
        else if (child)
            e->child_idx = (NM_SNAP_KIND_BOTH << 14) | c->side_count++;
        else
            e->child_idx = NM_SNAP_NO_CHILD;
        if (child && !isdot)
            kids[c->side_count - 1] = child;
    }
    return NM_ACTOR_CONTINUE;
}

static struct nm_dir_snap *nm_snap_alloc(u32 count, u32 nchild, u32 pool)
{
    size_t bytes = sizeof(struct nm_dir_snap) + count * sizeof(struct nm_snap_ent) +
                   nchild * sizeof(struct nm_node *) + pool;
    struct nm_dir_snap *snap;

    bytes = ALIGN(bytes, 8);
    if (bytes > NM_SNAP_MAX_BYTES) return NULL;
    snap = kzalloc(bytes, GFP_KERNEL);
    if (!snap) return NULL;
    atomic_set(&snap->refs, 1);
    spin_lock_init(&snap->cache_lock);
    snap->bytes = (u32)bytes;
    snap->count = count;
    snap->cap = count;
    snap->nchild = nchild;
    return snap;
}

static int nm_snap_collect_native(const struct path *pinned, const struct file_operations *orig_fop,
                                  struct nm_snap_collect *collect)
{
    struct file *f = dentry_open(pinned, O_RDONLY | O_CLOEXEC, current_cred());
    int res;

    if (IS_ERR(f)) return PTR_ERR(f);
    res = nm_call_iterate(f, &collect->ctx, orig_fop);
    fput(f);
    return res;
}

static void nm_snap_gate_fail(struct nm_node *node)
{
    mutex_lock(&nm_mutex);
    node->flags |= NM_NODE_NO_LEX_SNAP;
    mutex_unlock(&nm_mutex);
}

static void nm_snap_try_build(struct nm_node *node)
{
    struct nm_child_array *children;
    struct nm_snap_vtmp *vt = NULL;
    struct nm_dir_snap *snap = NULL, *existing;
    struct path pinned = { };
    bool got_pinned = false, perm_fail = false, transferred = false;
    const struct file_operations *orig_fop;
    struct nm_snap_collect collect;
    u32 gen;
    u32 nvirt = 0, i, bsz = 4096;
    int res;

    if (READ_ONCE(node->flags) & NM_NODE_NO_LEX_SNAP) return;
    rcu_read_lock();
    existing = rcu_dereference(node->snap);
    children = rcu_dereference(node->children);
    if (existing && children && existing->child_gen == READ_ONCE(children->gen)) {
        rcu_read_unlock();
        return;
    }
    rcu_read_unlock();

    mutex_lock(&nm_mutex);
    children = rcu_dereference_protected(node->children, lockdep_is_held(&nm_mutex));
    if (!children || !children->count || !node->pinned_path.dentry)
        goto perm_fail_locked;
    if (node->snap && node->snap->child_gen == READ_ONCE(children->gen)) {
        mutex_unlock(&nm_mutex);
        return;
    }
    {
        struct inode *pi = d_backing_inode(node->pinned_path.dentry);
        struct nm_dir_ops *ops;

        bsz = pi && pi->i_sb->s_blocksize ? (u32)pi->i_sb->s_blocksize : 4096;

        if (!pi || !nm_is_erofs_sb(pi->i_sb))
            goto perm_fail_locked;
        ops = nm_get_dir_ops(pi);
        orig_fop = ops ? ops->orig_fop : pi->i_fop;
    }
    if (!orig_fop || !(orig_fop->iterate_shared
#if defined(NM_HAS_ITERATE)
                       || orig_fop->iterate
#endif
                      ))
        goto perm_fail_locked;
    nvirt = children->count;
    if (nvirt > NM_SNAP_MAX_ENTRIES) goto perm_fail_locked;
    vt = kmalloc(nvirt * sizeof(*vt), GFP_KERNEL);
    if (!vt) {
        mutex_unlock(&nm_mutex);
        return;
    }
    {
        struct nm_child *entries = nm_entries(children);

        for (i = 0; i < nvirt; i++) {
            struct nm_node *c = entries[i].node;

            atomic_inc(&c->refs);
            vt[i].name = nm_node_name(c);
            vt[i].len = c->name_len;
            vt[i].child = c;
        }
    }
    path_get(&node->pinned_path);
    pinned = node->pinned_path;
    got_pinned = true;
    gen = READ_ONCE(children->gen);
    mutex_unlock(&nm_mutex);

    sort(vt, nvirt, sizeof(*vt), nm_snap_vtmp_cmp, NULL);
    memset(&collect, 0, sizeof(collect));
    collect.ctx.actor = nm_snap_collect_actor;
    collect.pass = 1;
    res = nm_snap_collect_native(&pinned, orig_fop, &collect);
    if (res < 0 || collect.bad) {
        perm_fail = collect.permanent;
        goto transient;
    }
    if (collect.count + nvirt > NM_SNAP_MAX_ENTRIES) {
        perm_fail = true;
        goto transient;
    }
    if (collect.pool_bytes > NM_SNAP_MAX_BYTES) {
        perm_fail = true;
        goto transient;
    }
    snap = nm_snap_alloc(collect.count + nvirt, nvirt, (u32)collect.pool_bytes);
    if (!snap) goto transient;
    snap->child_gen = gen;
    snap->bsz = bsz;
    memset(&collect, 0, sizeof(collect));
    collect.ctx.actor = nm_snap_collect_actor;
    collect.pass = 2;
    collect.snap = snap;
    collect.vt = vt;
    collect.nvirt = nvirt;
    res = nm_snap_collect_native(&pinned, orig_fop, &collect);
    if (res < 0 || collect.bad) goto transient;
    while (collect.vi < nvirt) nm_snap_put_virtual(&collect, collect.vi++);
    if (collect.wi > snap->cap) goto transient;
    snap->count = collect.wi;

    mutex_lock(&nm_mutex);
    {
        struct nm_child_array *cur = rcu_dereference_protected(node->children, lockdep_is_held(&nm_mutex));

        if (cur && READ_ONCE(cur->gen) == gen &&
            !(node->snap && node->snap->child_gen == gen) &&
            atomic_long_read(&nm_snap_bytes) + snap->bytes <= NM_SNAP_GLOBAL_MAX) {
            struct nm_dir_snap *old = node->snap;

            atomic_long_add(snap->bytes, &nm_snap_bytes);
            rcu_assign_pointer(node->snap, snap);
            transferred = true;
            if (old) nm_snap_put(old);
        }
    }
    mutex_unlock(&nm_mutex);
    goto cleanup;

transient:
    if (perm_fail) nm_snap_gate_fail(node);
cleanup:
    if (got_pinned) path_put(&pinned);
    if (vt) {
        if (!transferred)
            for (i = 0; i < nvirt; i++) nm_node_put(vt[i].child);
        kfree(vt);
    }
    if (snap && !transferred) kfree(snap);
    return;

perm_fail_locked:
    node->flags |= NM_NODE_NO_LEX_SNAP;
    mutex_unlock(&nm_mutex);
}

static NM_ACTOR_RET nm_actor_proxy(struct dir_context *ctx, const char *name, int namelen, loff_t offset, u64 ino, unsigned int d_type)
{
    struct nm_proxy_ctx *proxy = container_of(ctx, struct nm_proxy_ctx, ctx);
    struct dir_context *orig_ctx = proxy->orig_ctx;
    NM_ACTOR_RET ret;

    if (likely(namelen > 0 && !(namelen <= 2 && name[0] == '.' && (namelen == 1 || name[1] == '.')))) {
        if (likely(proxy->nr_targets)) {
            int n = proxy->nr_targets;
            struct nm_proxy_target *t = proxy->many ? proxy->targets : &proxy->fast;
            for (int i = 0; i < n; i++, t++) {
                if ((int)t->len == namelen && !memcmp(name, t->name, t->len)) {
                    rcu_guard();
                    struct nm_rule *rule = nm_select_rule(t->node, proxy->fsuid);
                    if (unlikely(rule && (!proxy->native_view || nm_rule_needs_readdir(t->node, rule)))) {
                        proxy->ctx.pos = offset;
                        return NM_ACTOR_CONTINUE;
                    }
                    break;
                }
            }
        } else {
            rcu_guard();
            struct nm_node *node = nm_find_child(proxy->dir_node, name, namelen);
            struct nm_rule *rule = node ? nm_select_rule(node, proxy->fsuid) : NULL;
            if (unlikely(rule && (!proxy->native_view || nm_rule_needs_readdir(node, rule)))) {
                proxy->ctx.pos = offset;
                return NM_ACTOR_CONTINUE;
            }
        }
    }

    orig_ctx->pos = proxy->ctx.pos;
    ret = orig_ctx->actor(orig_ctx, name, namelen, offset, ino, d_type);
    proxy->ctx.pos = orig_ctx->pos;
    if (unlikely(ret != NM_ACTOR_CONTINUE)) proxy->stopped = true;

    return ret;
}

static inline unsigned char nm_mode_to_dtype(umode_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:  return DT_REG;
	case S_IFDIR:  return DT_DIR;
	case S_IFLNK:  return DT_LNK;
	case S_IFCHR:  return DT_CHR;
	case S_IFBLK:  return DT_BLK;
	case S_IFIFO:  return DT_FIFO;
	case S_IFSOCK: return DT_SOCK;
	default:       return DT_UNKNOWN;
	}
}

static inline void nm_emit_virtual_children(struct dir_context *ctx, struct nm_node *dir_node, uid_t fsuid,
                                            bool native_view, bool dedupe, struct nm_dir_cursor *cur)
{
    if (unlikely(!dir_node)) return;

    char name_buf[NAME_MAX + 1];
    u32 id = cur && cur->index > 0 ? (u32)cur->index : 0;
    for (;; id++) {
        int name_len = 0;
        unsigned long v_ino = 0;
        unsigned char d_type = DT_UNKNOWN;
        bool do_emit = false, has_more = false;

        rcu_read_lock();
        struct nm_child_array *array = rcu_dereference(dir_node->children);
        if (array && id < (u32)array->count) {
            struct nm_child *entries = nm_entries(array);
            struct nm_node *node = entries[id].node;
            struct nm_rule *rule = nm_select_rule(node, fsuid);
            has_more = true;
            if (rule && !(rule->flags & NM_FLAG_WHITEOUT) && !(dedupe && (node->flags & NM_NODE_STOCK_EXISTS) &&
               node->v_ino == node->stock_ino) && (!native_view || nm_rule_needs_readdir(node, rule))) {
                name_len = node->name_len;
                if (likely(name_len <= NAME_MAX)) {
                    memcpy(name_buf, nm_node_name(node), name_len);
                    v_ino = node->v_ino;
                    d_type = rule->d_type;
                    do_emit = true;
                }
            }
        }
        rcu_read_unlock();
        if (!has_more) { ctx->pos = (loff_t)id + 1; break; }

        ctx->pos = (loff_t)(id + 1);
        if (do_emit && unlikely(!dir_emit(ctx, name_buf, name_len, v_ino, d_type))) break;
    }
    if (cur) cur->index = (s32)id;
}

static void nm_snap_emit(struct dir_context *ctx, struct nm_dir_snap *snap, struct nm_dir_cursor *cur,
                         uid_t fsuid, bool native_view, bool opaque, bool uid_blocked)
{
    struct nm_snap_layout l;
    struct nm_snap_vis v;
    u32 i = cur->index >= 0 ? (u32)cur->index + 1 : 0;

    nm_snap_cursor_load_layout(cur, &l);
    cur->flags = (cur->flags & NM_CUR_DEDUPE) | (native_view ? NM_CUR_VIEW : 0) |
                 (opaque ? NM_CUR_OPAQUE : 0);
    for (; i < snap->count; i++) {
        struct nm_snap_layout next;
        u32 off;

        nm_snap_classify(snap, i, fsuid, native_view, opaque, uid_blocked, &v);
        cur->index = (s32)i;
        if (!v.emit)
            continue;
        off = nm_snap_pack_peek(&l, snap->bsz, v.len);
        next = l;
        nm_snap_pack_commit(&next, snap->bsz, v.len);
        ctx->pos = (loff_t)off;
        if (unlikely(!dir_emit(ctx, v.name, v.len, v.ino, v.dtype))) {
            cur->index = (s32)i - 1;
            nm_snap_cursor_store_layout(cur, &l);
            ctx->pos = (loff_t)off;
            return;
        }
        l = next;
    }
    if (snap->count) {
        cur->index = (s32)snap->count - 1;
        nm_snap_cursor_store_layout(cur, &l);
        ctx->pos = (loff_t)nm_snap_layout_final(&l);
    }
}

static struct nm_dir_cursor *nm_snap_pin_full(struct file *file, struct nm_node *node)
{
    struct nm_dir_snap *s = nm_snap_acquire(node);
    struct nm_dir_cursor *cur;

    if (!s) return NULL;
    cur = nm_dir_cursor_new(file, -1, false, s);
    nm_snap_put(s);
    return cur;
}

static struct nm_dir_cursor *nm_snap_try_pin(struct file *file, struct nm_node *node)
{
    nm_snap_try_build(node);
    return nm_snap_pin_full(file, node);
}

static inline bool nm_iterate_complete(struct file *file, loff_t prev_pos, loff_t pos)
{
    struct inode *inode = file_inode(file);

    if (nm_is_immutable_fs(inode->i_sb))
        return pos >= i_size_read(inode);
    return pos == prev_pos;
}

static int nm_iterate_view(struct file *file, struct dir_context *ctx, const struct file_operations *fop,
                           struct nm_node *dir_node, bool native_view, bool opaque, uid_t fsuid, bool uid_blocked)
{
    struct file *real_file = native_view ? file : file->private_data;
    int needs_proxy_count = dir_node ? READ_ONCE(dir_node->needs_proxy_count) : 0;
    int res = 0;
    bool no_proxy = needs_proxy_count == 0;

    if (dir_node && no_proxy && real_file && rcu_access_pointer(dir_node->children)) {
        struct super_block *sb = file_inode(real_file)->i_sb;
        unsigned long magic = sb->s_magic;
        if (((magic == EXT4_SUPER_MAGIC || magic == F2FS_SUPER_MAGIC) && !sb_rdonly(sb)) || !native_view)
            no_proxy = false;
    }

    if ((opaque && !uid_blocked) || !real_file) {
        if (ctx->pos < 2 && !dir_emit_dots(file, ctx)) return 0;
        goto emit_virtual;
    }
    if (unlikely(uid_blocked || !dir_node))
        return nm_call_iterate(real_file, ctx, fop);

    if (no_proxy) {
        loff_t prev_pos = ctx->pos;
        res = nm_call_iterate(real_file, ctx, fop);
        if (res < 0 || !nm_iterate_complete(real_file, prev_pos, ctx->pos)) return res;
        goto emit_virtual;
    }

    struct nm_proxy_ctx proxy_ctx = {
        .ctx.actor = nm_actor_proxy, .ctx.pos = ctx->pos, .orig_ctx = ctx,
        .dir_node = dir_node, .fsuid = fsuid, .native_view = native_view,
    };
    struct nm_proxy_target *targets = NULL;
    if (needs_proxy_count > 0) {
        if (needs_proxy_count > 1)
            targets = kcalloc(needs_proxy_count, sizeof(*targets), GFP_KERNEL);
        rcu_guard();
        struct nm_child_array *arr = rcu_dereference(dir_node->children);
        if (arr) {
            if (needs_proxy_count == 1) {
                struct nm_node *fn = NULL;
                if (arr->count == 1) fn = nm_entries(arr)[0].node;
                else {
                    for (u32 i = 0; i < (u32)arr->count; i++) {
                        struct nm_node *cand = nm_entries(arr)[i].node;
                        struct nm_rule_array *rules = rcu_dereference(cand->rules);
                        if (!nm_node_needs_proxy(cand, rules)) continue;
                        if (fn) { fn = NULL; break; }
                        fn = cand;
                    }
                }
                if (fn && fn->name_len > 0 && fn->name_len <= NAME_MAX) {
                    atomic_inc(&fn->refs);
                    proxy_ctx.fast.node = fn;
                    proxy_ctx.fast.name = nm_node_name(fn);
                    proxy_ctx.fast.len = (u8)fn->name_len;
                    proxy_ctx.nr_targets = 1;
                }
            } else if (targets) {
                int n = 0;
                for (u32 i = 0; i < (u32)arr->count && n < needs_proxy_count; i++) {
                    struct nm_node *cand = nm_entries(arr)[i].node;
                    struct nm_rule_array *rules = rcu_dereference(cand->rules);
                    if (!nm_node_needs_proxy(cand, rules) || cand->name_len <= 0 || cand->name_len > NAME_MAX) continue;
                    atomic_inc(&cand->refs);
                    targets[n].node = cand;
                    targets[n].name = nm_node_name(cand);
                    targets[n].len = (u8)cand->name_len;
                    n++;
                }
                proxy_ctx.targets = targets;
                proxy_ctx.nr_targets = n;
                proxy_ctx.many = true;
            }
        }
    }
    loff_t prev_pos = ctx->pos;
    res = nm_call_iterate(real_file, &proxy_ctx.ctx, fop);
    ctx->pos = proxy_ctx.ctx.pos;
    if (targets) {
        for (int i = 0; i < proxy_ctx.nr_targets; i++)
            nm_node_put(targets[i].node);
        kfree(targets);
    } else if (proxy_ctx.nr_targets == 1) {
        nm_node_put(proxy_ctx.fast.node);
    }
    if (res < 0 || proxy_ctx.stopped || !nm_iterate_complete(real_file, prev_pos, ctx->pos)) return res;

emit_virtual:
    if (likely(!uid_blocked)) {
        bool dedupe = no_proxy && !opaque && real_file && native_view;
        struct nm_dir_cursor *cur = nm_dir_cursor_new(file, 0, dedupe, NULL);
        if (cur) nm_emit_virtual_children(ctx, dir_node, fsuid, native_view, dedupe, cur);
    }
    return res;
}

/*** i_op / s_op / f_op Hijacking Hooks ***/
static struct dentry *nm_hijacked_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    const struct inode_operations *orig_iop;
    struct nm_rule_info rule_info = {0};
    struct nm_dir_ops *nm_iop = NULL;
    struct dentry *res, *target;
    bool found = false, has_node = false, sb_pseudo = false;

    rcu_read_lock();
    orig_iop = rcu_dereference(dir->i_op);
    if (likely((nm_iop = nm_get_nm_iop(orig_iop)))) {
        orig_iop = nm_iop->orig_iop;
        sb_pseudo = nm_iop->sb_pseudo;
        struct nm_node *dir_node = rcu_dereference(nm_iop->node);
        struct nm_node *node = nm_find_child(dir_node, dentry->d_name.name, dentry->d_name.len);
        has_node = node != NULL;
        if (has_node) {
            uid_t fsuid = current_fsuid().val;
            if (likely(!nm_is_uid_blocked_rcu(fsuid))) found = nm_resolve_rule_from_node(node, fsuid, &rule_info);
        }
    }
    rcu_read_unlock();

    if (found)
        return nm_materialize_rule(dir, dentry, &rule_info, flags);

    if (likely(orig_iop && orig_iop->lookup)) {
        target = (res = orig_iop->lookup(dir, dentry, flags)) ? res : dentry;
        if (likely(!IS_ERR(target)) && has_node && !sb_pseudo)
            nm_hijack_dentry_ops(dir, target, false);
        return res;
    }
    return ERR_PTR(-EOPNOTSUPP);
}

static bool nm_snap_seek_pin(struct file *file, struct nm_node *node, int whence, loff_t offset,
                             bool view, bool opaque)
{
    struct nm_dir_snap *snap;
    struct nm_dir_cursor *cur;
    uid_t fsuid = current_fsuid().val;
    bool blocked = nm_is_uid_blocked(fsuid);
    loff_t target;

    if (!node) return false;
    snap = nm_snap_acquire(node);
    if (!snap) return false;
    if (whence == SEEK_CUR) {
        target = file->f_pos + offset;
        if ((offset > 0 && target < file->f_pos) || (offset < 0 && target > file->f_pos))
            goto fail;
    } else if (whence == SEEK_SET) {
        target = offset;
    } else if (whence == SEEK_END) {
        u32 fin = nm_snap_walk_final(snap, fsuid, view, opaque, blocked);

        if (offset > 0 && (u64)offset > (u64)LLONG_MAX - fin)
            goto fail;
        target = (loff_t)fin + offset;
    } else {
        goto fail;
    }
    if (target < 0) goto fail;
    cur = nm_dir_cursor_new(file, 0, false, snap);
    nm_snap_put(snap);
    if (!cur) return false;
    if (view) cur->flags |= NM_CUR_VIEW;
    if (opaque) cur->flags |= NM_CUR_OPAQUE;
    nm_snap_layout_seek(snap, target, fsuid, view, opaque, blocked, cur);
    nm_dir_cursor_set_pos(file, target);
    return true;
fail:
    nm_snap_put(snap);
    return false;
}

static loff_t nm_hijacked_dir_llseek(struct file *file, loff_t offset, int whence)
{
    if ((whence == SEEK_SET || whence == SEEK_CUR || whence == SEEK_END) && !nm_dir_cursor_of(file)) {
        struct nm_dir_ops *ops = nm_get_nm_fop(file->f_op);
        struct nm_node *node = NULL;
        bool opaque = false;
        uid_t fsuid = current_fsuid().val;

        if (ops) {
            rcu_read_lock();
            node = rcu_dereference(ops->node);
            rcu_read_unlock();
        }
        if (node && (node->flags & NM_NODE_HAS_OPAQUE) && !nm_is_uid_blocked(fsuid)) {
            rcu_guard();
            struct nm_rule *rule = nm_select_rule(node, fsuid);

            if (rule && (rule->flags & NM_FLAG_OPAQUE))
                opaque = true;
        }
        if (node && nm_snap_seek_pin(file, node, whence, offset, true, opaque)) {
            struct nm_dir_cursor *cur = nm_dir_cursor_of(file);

            return cur ? file->f_pos : offset;
        }
    }
    return nm_dir_cursor_llseek(file, offset, whence, nm_get_nm_fop(file->f_op)->orig_fop->llseek);
}

static int nm_hijacked_iterate_dir(struct file *file, struct dir_context *ctx)
{
    const struct file_operations *orig_fop;
    struct nm_node *n, *dir_node = NULL;
    struct nm_dir_ops *nm_fop;
    struct nm_dir_cursor *cur = nm_dir_cursor_of(file);
    bool cookie_mode = cur && (cur->index >= 0 || (cur->snap));
    bool opaque = false;

    if (cur && cur->index < 0 && !(cur->snap)) {
        nm_dir_cursor_drop(file, cur);
        cur = NULL;
        cookie_mode = false;
    }

    rcu_read_lock();
    orig_fop = rcu_dereference(file->f_op);
    if ((nm_fop = nm_get_nm_fop(orig_fop))) {
        orig_fop = nm_fop->orig_fop;
        if ((n = rcu_dereference(nm_fop->node)) && rcu_access_pointer(n->children) &&
            (READ_ONCE(n->readdir_count) || cookie_mode))
            dir_node = n;
    }
    rcu_read_unlock();

    if (unlikely(!orig_fop || !dir_node)) {
        if (!orig_fop) return -ENOTDIR;
        if (cur) nm_dir_cursor_drop(file, cur);
        return nm_call_iterate(file, ctx, orig_fop);
    }

    uid_t fsuid = current_fsuid().val;
    bool uid_blocked = nm_is_uid_blocked(fsuid);

    if (unlikely(!uid_blocked && (dir_node->flags & NM_NODE_HAS_OPAQUE))) {
        struct nm_rule *rule;
        rcu_guard();
        if ((rule = nm_select_rule(dir_node, fsuid)) && (rule->flags & NM_FLAG_OPAQUE))
            opaque = true;
    }

    if (!cur && dir_node)
        cur = nm_snap_try_pin(file, dir_node);
    if (cur && cur->snap) {
        nm_snap_emit(ctx, cur->snap, cur, fsuid, true, opaque, uid_blocked);
        return 0;
    }
    if (cookie_mode) {
        if (likely(!uid_blocked))
            nm_emit_virtual_children(ctx, dir_node, fsuid, true, !!(cur->flags & NM_CUR_DEDUPE), cur);
        return 0;
    }
    return nm_iterate_view(file, ctx, orig_fop, dir_node, true, opaque, fsuid, uid_blocked);
}

static int nm_hijacked_dir_release(struct inode *inode, struct file *file)
{
    struct nm_dir_ops *nm_fop = nm_get_nm_fop(file->f_op);
    const struct file_operations *orig_fop = nm_fop ? nm_fop->orig_fop : NULL;
    struct nm_dir_cursor *cur = nm_dir_cursor_of(file);
    if (cur) nm_dir_cursor_drop(file, cur);
    return (orig_fop && orig_fop->release) ? orig_fop->release(inode, file) : 0;
}

static int nm_hijacked_unlink(struct inode *dir, struct dentry *dentry)
{
    const struct inode_operations *orig_iop;
    struct nm_dir_ops *nm_iop;
    struct nm_node *dir_node, *node;
    struct nm_rule *rule;
    struct inode *inode = d_inode(dentry);
    uid_t fsuid = current_fsuid().val;
    int ret;

    if (unlikely(!inode))
        return -ENOENT;

    orig_iop = smp_load_acquire(&dir->i_op);
    if ((nm_iop = nm_get_nm_iop(orig_iop)))
        orig_iop = nm_iop->orig_iop;
    if (unlikely(!nm_iop || !nm_inode_is_virtual(inode) || nm_is_uid_blocked(fsuid)))
        goto do_real_unlink;

    if (!mutex_trylock(&nm_mutex)) return -EBUSY;
    dir_node = rcu_dereference_protected(nm_iop->node, lockdep_is_held(&nm_mutex));
    node = nm_find_child(dir_node, dentry->d_name.name, dentry->d_name.len);
    if (unlikely(!node || !(rule = nm_select_rule(node, fsuid)) || (!rule->target_uid && !rule->uid_end))) {
        mutex_unlock(&nm_mutex);
        goto do_real_unlink;
    }

    ret = nm_del_rule_locked(node->path, node->path_len, rule->target_uid, rule->uid_end, rule->deny_start, rule->deny_end);
    mutex_unlock(&nm_mutex);
    if (ret)
        return ret;

    d_drop(dentry);
    return 0;

do_real_unlink:
    if (nm_inode_is_virtual(inode)) return -ENOENT;
    if (orig_iop && orig_iop->unlink)
        return orig_iop->unlink(dir, dentry);
    return -EPERM;
}

static inline const struct inode_operations *nm_get_real_iop(struct inode *dir)
{
    const struct inode_operations *iop = smp_load_acquire(&dir->i_op);
    struct nm_dir_ops *ops = nm_get_nm_iop(iop);
    return ops ? ops->orig_iop : iop;
}

static int nm_hijacked_rename(IDMAP_ARG struct inode *old_dir, struct dentry *old_dentry,
                               struct inode *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    const struct inode_operations *orig_iop;
    struct inode *old_inode = d_inode(old_dentry);
    struct inode *new_inode = d_inode(new_dentry);

    if ((old_inode && nm_inode_is_virtual(old_inode)) || (new_inode && nm_inode_is_virtual(new_inode)))
        return -EPERM;

    orig_iop = nm_get_real_iop(old_dir);
    if (orig_iop && orig_iop->rename)
        return orig_iop->rename(IDMAP_CALL old_dir, old_dentry, new_dir, new_dentry, flags);
    return -EPERM;
}

static int nm_hijacked_rmdir(struct inode *dir, struct dentry *dentry)
{
    const struct inode_operations *orig_iop;
    struct inode *inode = d_inode(dentry);
    if (inode && nm_inode_is_virtual(inode))
        return -EPERM;
    orig_iop = nm_get_real_iop(dir);
    if (orig_iop && orig_iop->rmdir)
        return orig_iop->rmdir(dir, dentry);
    return -EPERM;
}

static int nm_hijacked_link(struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    const struct inode_operations *orig_iop;
    struct inode *inode = d_inode(old_dentry);

    if (inode && nm_inode_is_virtual(inode))
        return -EPERM;
    orig_iop = nm_get_real_iop(dir);
    if (orig_iop && orig_iop->link)
        return orig_iop->link(old_dentry, dir, new_dentry);
    return -EPERM;
}

static int nm_hijacked_drop_inode(struct inode *inode)
{
    struct nm_sop *nm_sop;
    if (nm_inode_is_virtual(inode)) return 1;

    nm_sop = nm_get_nm_sop(smp_load_acquire(&inode->i_sb->s_op));
    if (nm_sop && nm_sop->orig_sop && nm_sop->orig_sop->drop_inode)
        return nm_sop->orig_sop->drop_inode(inode);

    return !inode->i_nlink || inode_unhashed(inode);
}

static void nm_hijacked_evict_inode(struct inode *inode)
{
    struct nm_sop *nm_sop;

    if (nm_inode_is_virtual(inode)) {
        nm_destroy_virtual_inode(inode);
        truncate_inode_pages_final(&inode->i_data);
        clear_inode(inode);
        return;
    }
    nm_destroy_hijacked_inode(inode);
    nm_sop = nm_get_nm_sop(smp_load_acquire(&inode->i_sb->s_op));
    if (nm_sop && nm_sop->orig_sop && nm_sop->orig_sop->evict_inode) {
        nm_sop->orig_sop->evict_inode(inode);
    } else {
        truncate_inode_pages_final(&inode->i_data);
        clear_inode(inode);
    }
}

static void nm_hijacked_put_super(struct super_block *sb)
{
    const struct super_operations *orig_sop;
    struct nm_sop *nm_sop;

    mutex_lock(&nm_mutex);
    orig_sop = smp_load_acquire(&sb->s_op);
    if ((nm_sop = nm_get_nm_sop(orig_sop))) {
        orig_sop = nm_sop->orig_sop;
        if (nm_sop->sb == sb) nm_unhook_superblock_locked(nm_sop);
    }
    mutex_unlock(&nm_mutex);

    if (orig_sop && orig_sop->put_super)
        orig_sop->put_super(sb);
}

/*** file / inode / superblock operations ***/

/** File operations **/
static int noinline nm_open_real_file(struct inode *inode, struct file *file, struct nm_inode_info *info)
{
    struct file *real_file = dentry_open(&info->r_path, (file->f_flags & ~(O_CREAT | O_EXCL | O_NOCTTY)), file->f_cred);
    if (IS_ERR(real_file)) return PTR_ERR(real_file);

    if (!S_ISDIR(inode->i_mode)) nm_sync_inode_size(inode, file_inode(real_file));
    file->private_data = real_file;
    return 0;
}

static int nm_open(struct inode *inode, struct file *file)
{
    struct nm_inode_info *info = inode->i_private;
    struct inode *r_inode;

    if (unlikely(!info)) return -ENODEV;
    if (unlikely(!info->r_path.dentry)) {
        file->private_data = NULL;
        return 0;
    }

    if ((r_inode = info->r_inode) && r_inode->i_nlink && nm_can_read_direct(inode, file, info, r_inode)) {
        nm_sync_inode_size(inode, r_inode);
        file->private_data = NULL;
        return 0;
    }

    return nm_open_real_file(inode, file, info);
}

static int noinline nm_release_real_file(struct file *file)
{
    fput(file->private_data);
    file->private_data = NULL;
    return 0;
}

static int nm_release(struct inode *inode, struct file *file)
{
    struct nm_dir_cursor *cur;

    if (S_ISDIR(inode->i_mode) && (cur = nm_dir_cursor_of(file)))
        nm_dir_cursor_drop(file, cur);
    if (likely(!file->private_data))
        return 0;
    return nm_release_real_file(file);
}

static loff_t nm_llseek(struct file *file, loff_t offset, int whence)
{
    struct file *real_file = file->private_data;
	loff_t ret;

    if (real_file) {
        real_file->f_pos = file->f_pos;
        ret = vfs_llseek(real_file, offset, whence);
        if (likely(ret >= 0)) {
            file->f_pos = real_file->f_pos;
            if (whence == SEEK_END || whence == SEEK_DATA || whence == SEEK_HOLE)
                nm_sync_inode_size(file_inode(file), file_inode(real_file));
        }
        return ret;
    }

	ret = generic_file_llseek(file, offset, whence);
    if (ret >= 0 && (whence == SEEK_END || whence == SEEK_DATA || whence == SEEK_HOLE)) {
        struct inode *inode = file_inode(file);
        struct nm_inode_info *info = READ_ONCE(inode->i_private);
        struct inode *r_inode = info ? READ_ONCE(info->r_inode) : NULL;
        if (r_inode) nm_sync_inode_size(inode, r_inode);
    }
    return ret;
}

static ssize_t nm_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
    struct file *file = iocb->ki_filp;
    struct file *real_file = file->private_data;
    ssize_t ret;

    if (!real_file) {
        if (unlikely(iocb->ki_flags & IOCB_DIRECT)) return -EINVAL;
        return generic_file_read_iter(iocb, to);
    }
    ssize_t (*read_iter)(struct kiocb *, struct iov_iter *) = real_file->f_op->read_iter;
    if (!read_iter) return -EINVAL;
    if (unlikely(!is_sync_kiocb(iocb) && (iocb->ki_flags & IOCB_DIRECT))) return -EOPNOTSUPP;

    iocb->ki_filp = real_file;
    ret = read_iter(iocb, to);
    iocb->ki_filp = file;

    return ret;
}

static ssize_t nm_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
    struct file *file = iocb->ki_filp;
    struct file *real_file = file->private_data;
    ssize_t ret;
    ssize_t (*write_iter)(struct kiocb *, struct iov_iter *) = real_file ? real_file->f_op->write_iter : NULL;
    if (!write_iter) return -EINVAL;
    if (unlikely(!is_sync_kiocb(iocb) && (iocb->ki_flags & IOCB_DIRECT))) return -EOPNOTSUPP;

    iocb->ki_filp = real_file;
    ret = write_iter(iocb, from);
    iocb->ki_filp = file;
    if (ret > 0) nm_sync_inode_size(file_inode(file), file_inode(real_file));

    return ret;
}

static unsigned int nm_getflags_value(struct nm_inode_info *info)
{
    struct inode *r_inode = info ? info->r_inode : NULL;
    unsigned int flags = 0;

    if (r_inode) {
        if (IS_SYNC(r_inode)) flags |= FS_SYNC_FL;
        if (IS_APPEND(r_inode)) flags |= FS_APPEND_FL;
        if (IS_IMMUTABLE(r_inode)) flags |= FS_IMMUTABLE_FL;
        if (IS_NOATIME(r_inode)) flags |= FS_NOATIME_FL;
        #ifdef FS_VERITY_FL
        if (IS_VERITY(r_inode)) flags |= FS_VERITY_FL;
        #endif
    }
    return flags;
}

static long nm_ioctl(struct file *filp, unsigned int cmd, unsigned long arg, bool compat)
{
    struct inode *inode = file_inode(filp);
    struct nm_inode_info *info = inode->i_private;
    struct file *real_file = filp->private_data;

    if (((!compat && cmd == FS_IOC_GETFLAGS)
#ifdef CONFIG_COMPAT
         || (compat && (cmd == FS_IOC32_GETFLAGS || cmd == FS_IOC_GETFLAGS))
#endif
        ) && nm_inode_is_virtual(inode) && info && info->erofs) {
        unsigned int eflags = FS_IMMUTABLE_FL;
#ifdef FS_VERITY_FL
        if (IS_VERITY(inode)) eflags |= FS_VERITY_FL;
#endif
#ifdef CONFIG_COMPAT
        if (compat)
            return put_user(eflags, (compat_uint_t __user *)arg);
#endif
        return put_user(eflags, (int __user *)arg);
    }
    if (((!compat && cmd == FS_IOC_GETVERSION)
#ifdef CONFIG_COMPAT
         || (compat && (cmd == FS_IOC32_GETVERSION || cmd == FS_IOC_GETVERSION))
#endif
        ) && nm_inode_is_virtual(inode) && info && info->erofs) {
#ifdef CONFIG_COMPAT
        if (compat)
            return put_user(0, (compat_uint_t __user *)arg);
#endif
        return put_user(0, (int __user *)arg);
    }
    if (real_file) return nm_call_ioctl(real_file, cmd, arg, compat);

    switch (cmd) {
    case FIONREAD: {
        loff_t avail = i_size_read(inode) - filp->f_pos;
        if (avail < 0) avail = 0;
        int bytes = (avail > INT_MAX) ? INT_MAX : (int)avail;
        return put_user(bytes, (int __user *)arg);
    }

    case FIOQSIZE: {
        loff_t res = ((loff_t)inode->i_blocks << 9) + inode->i_bytes;
        return copy_to_user((void __user *)arg, &res, sizeof(res)) ? -EFAULT : 0;
    }

    case FS_IOC_GETFLAGS:
        return put_user(nm_getflags_value(info), (int __user *)arg);

    case FS_IOC_GETVERSION:
        return put_user(inode->i_generation, (int __user *)arg);

#ifdef CONFIG_COMPAT
    case FS_IOC32_GETFLAGS:
        return put_user(nm_getflags_value(info), (compat_uint_t __user *)arg);

    case FS_IOC32_GETVERSION:
        return put_user(inode->i_generation, (compat_uint_t __user *)arg);
#endif

    case FIGETBSZ:
        return put_user(inode->i_sb->s_blocksize, (int __user *)arg);

    default:
        break;
    }

    if (info && info->r_path.dentry) {
        struct file *target_filp = dentry_open(&info->r_path, (filp->f_flags & ~O_ACCMODE) | O_LARGEFILE, filp->f_cred);
        if (IS_ERR(target_filp)) return PTR_ERR(target_filp);
        long ret = nm_call_ioctl(target_filp, cmd, arg, compat);
        fput(target_filp);
        return ret;
    }

    return -ENOTTY;
}

static long nm_unlocked_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    return nm_ioctl(file, cmd, arg, false);
}

#ifdef CONFIG_COMPAT
static long nm_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    return nm_ioctl(file, cmd, arg, true);
}
#endif

static ssize_t nm_splice_read(struct file *in, loff_t *ppos, struct pipe_inode_info *pipe,
                              size_t len, unsigned int flags)
{
    struct file *real_file = in->private_data;

    if (!real_file) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0)
        return filemap_splice_read(in, ppos, pipe, len, flags);
#else
        return generic_file_splice_read(in, ppos, pipe, len, flags);
#endif
    }
    if (!real_file->f_op->splice_read) return -EINVAL;
    return real_file->f_op->splice_read(real_file, ppos, pipe, len, flags);
}

static ssize_t nm_splice_write(struct pipe_inode_info *pipe, struct file *out,
                               loff_t *ppos, size_t len, unsigned int flags)
{
    struct file *real_file = out->private_data;
    if (!real_file) return 0;
    if (!real_file->f_op->splice_write) return -EINVAL;
    return real_file->f_op->splice_write(pipe, real_file, ppos, len, flags);
}

static int nm_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
    struct file *real_file = file->private_data;
    if (!real_file) return file_write_and_wait_range(file, start, end);
    if (!real_file->f_op->fsync) return -EINVAL;
    return real_file->f_op->fsync(real_file, start, end, datasync);
}

/** Inode operations **/
static ssize_t nm_listxattr(struct dentry *dentry, char *buffer, size_t size)
{
    struct nm_inode_info *info = d_backing_inode(dentry)->i_private;
    struct inode *r_inode;

    if (unlikely(!info)) return -EIO;
    if (!(r_inode = info->r_inode) || !r_inode->i_op->listxattr) return 0;
    return r_inode->i_op->listxattr(info->r_path.dentry, buffer, size);
}

static void nm_erofs_stat_fixup(struct kstat *stat, struct nm_node *node, u32 bsz)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
    u32 pre = 0;
    u8 sflags = node ? smp_load_acquire(&node->stock_flags) : 0;
    bool compressed = !!(sflags & NM_STOCKF_COMPRESSED);
#ifdef STATX_ATTR_AUTOMOUNT
    pre |= STATX_ATTR_AUTOMOUNT;
#endif
#ifdef STATX_ATTR_DAX
    pre |= STATX_ATTR_DAX;
#endif
#ifdef STATX_ATTR_VERITY
    pre |= STATX_ATTR_VERITY;
#endif

    stat->attributes = (stat->attributes & pre) | (compressed ? STATX_ATTR_COMPRESSED : 0) |
                       STATX_ATTR_IMMUTABLE;
    stat->attributes_mask = (stat->attributes_mask & pre) | pre |
                            STATX_ATTR_COMPRESSED | STATX_ATTR_IMMUTABLE;
    stat->result_mask &= ~STATX_BTIME;
    stat->btime = (struct timespec64){ };
    if (sflags & NM_STOCKF_TIME) {
        struct timespec64 ts = { .tv_sec = (s64)(s32)(node->stock_time >> 32),
                                 .tv_nsec = (s32)(node->stock_time & 0xFFFFFFFFu) };

        stat->atime = stat->mtime = stat->ctime = ts;
    } else {
        stat->atime.tv_nsec = stat->mtime.tv_nsec = stat->ctime.tv_nsec = 0;
        stat->atime.tv_sec = stat->mtime.tv_sec;
        stat->ctime.tv_sec = stat->mtime.tv_sec;
    }
    if (sflags & NM_STOCKF_UG) {
        stat->uid = make_kuid(&init_user_ns, (uid_t)(node->stock_ug >> 32));
        stat->gid = make_kgid(&init_user_ns, (gid_t)node->stock_ug);
    }
    if (bsz) {
        stat->blksize = bsz;
        if (sflags & NM_STOCKF_BLOCKS)
            stat->blocks = node->stock_blocks;
        else if (!compressed)
            stat->blocks = (u64)((stat->size + (loff_t)bsz - 1) & ~((loff_t)bsz - 1)) >> 9;
    }
#ifdef STATX_CHANGE_COOKIE
    stat->result_mask &= ~STATX_CHANGE_COOKIE;
    stat->change_cookie = 0;
#endif
#endif
}

#ifndef NM_HAS_GETATTR_REQUEST_MASK
static int nm_getattr(struct vfsmount *mnt, struct dentry *dentry, struct kstat *stat)
#else
static int nm_getattr(IDMAP_ARG const struct path *path, struct kstat *stat, u32 request_mask, unsigned int query_flags)
#endif
{
#ifdef NM_HAS_GETATTR_REQUEST_MASK
    struct dentry *dentry = path->dentry;
#endif
    struct inode *r_inode, *v_inode = d_backing_inode(dentry);
    struct nm_inode_info *info = v_inode->i_private;
    int res = 0;

    if (unlikely(!info)) return -EIO;
    if (unlikely(!(r_inode = info->r_inode) || !r_inode->i_nlink || !r_inode->i_op || !r_inode->i_op->getattr)) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
        generic_fillattr(IDMAP_CALL request_mask, v_inode, stat);
#else
        generic_fillattr(IDMAP_CALL v_inode, stat);
#endif
    } else {
#ifndef NM_HAS_GETATTR_REQUEST_MASK
        res = r_inode->i_op->getattr(info->r_path.mnt, info->r_path.dentry, stat);
#else
        res = r_inode->i_op->getattr(IDMAP_PATH(info->r_path) &info->r_path, stat, request_mask, query_flags);
#endif
        if (likely(res == 0)) {
            stat->ino = v_inode->i_ino;
            stat->dev = v_inode->i_sb->s_dev;
            stat->mode = nm_visible_mode(stat->mode);
        }
    }

    if (likely(res == 0) && S_ISDIR(v_inode->i_mode) && info->node &&
        (READ_ONCE(info->node->flags) & NM_NODE_DIR_DELTA))
        nm_apply_dir_nlink(stat, info->node, current_fsuid().val, false);
    if (likely(res == 0) && S_ISDIR(v_inode->i_mode) && info->node) {
        struct nm_dir_snap *ss = nm_snap_acquire(info->node);

        if (ss) {
            uid_t fsuid = current_fsuid().val;
            u32 fin;

            nm_snap_sample(info->node, ss, fsuid, false, info->opaque,
                           nm_is_uid_blocked(fsuid), &fin, NULL);
            stat->size = fin;
            nm_snap_put(ss);
        }
    }
    if (likely(res == 0) && info->erofs)
        nm_erofs_stat_fixup(stat, info->node, (u32)v_inode->i_sb->s_blocksize);
    return res;
}

static int nm_setattr(IDMAP_ARG struct dentry *dentry, struct iattr *attr)
{
    struct inode *v_inode = d_inode(dentry);
    struct nm_inode_info *info = v_inode->i_private;
    struct inode *r_inode;
    int err;

    if (unlikely(!info)) return -EIO;
    if (!info->r_path.dentry) return 0;

    r_inode = info->r_inode;
    inode_lock(r_inode);
    err = notify_change(IDMAP_CALL info->r_path.dentry, attr, NULL);
    inode_unlock(r_inode);

    if (likely(!err)) {
        if (attr->ia_valid & ATTR_SIZE) nm_sync_inode_size(v_inode, r_inode);
        if (attr->ia_valid & ATTR_MODE) v_inode->i_mode = nm_visible_mode(r_inode->i_mode);
        if (attr->ia_valid & ATTR_UID)  v_inode->i_uid = r_inode->i_uid;
        if (attr->ia_valid & ATTR_GID)  v_inode->i_gid = r_inode->i_gid;
        nm_sync_inode_times(v_inode, r_inode);
    }
    return err;
}

static const char *nm_get_link(struct dentry *dentry, struct inode *inode, struct delayed_call *done)
{
    struct nm_inode_info *info = inode->i_private;
    struct inode *real_inode;
    if (unlikely(!info || !info->r_path.dentry)) return ERR_PTR(-ECHILD);

    real_inode = info->r_inode;
    if (unlikely(!real_inode || !real_inode->i_nlink)) return ERR_PTR(-EINVAL);
    if (real_inode->i_op->get_link)
        return real_inode->i_op->get_link(dentry ? info->r_path.dentry : NULL, real_inode, done);

    return ERR_PTR(-EINVAL);
}

/** Directory operations **/
static loff_t nm_dir_llseek(struct file *file, loff_t offset, int whence)
{
    if ((whence == SEEK_SET || whence == SEEK_CUR || whence == SEEK_END) && !nm_dir_cursor_of(file)) {
        struct nm_inode_info *info = READ_ONCE(file_inode(file)->i_private);

        if (info && info->node && nm_snap_seek_pin(file, info->node, whence, offset, false, info->opaque))
            return file->f_pos;
    }
    return nm_dir_cursor_llseek(file, offset, whence, default_llseek);
}

static int nm_dir_iterate_dir(struct file *file, struct dir_context *ctx)
{
    struct nm_inode_info *info = READ_ONCE(file_inode(file)->i_private);
    struct nm_dir_cursor *cur = nm_dir_cursor_of(file);
    struct file *real_file = cur ? cur->orig_priv : file->private_data;
    uid_t fsuid = current_fsuid().val;
    bool uid_blocked;

    if (unlikely(!info)) return -ENODEV;
    if (cur && cur->index < 0 && !(cur->snap)) {
        nm_dir_cursor_drop(file, cur);
        cur = NULL;
        real_file = file->private_data;
    }
    uid_blocked = nm_is_uid_blocked(fsuid);
    if (!cur && info->node)
        cur = nm_snap_try_pin(file, info->node);
    if (cur && cur->snap) {
        nm_snap_emit(ctx, cur->snap, cur, fsuid, false, info->opaque, uid_blocked);
        return 0;
    }
    if (cur) {
        if (likely(!uid_blocked))
            nm_emit_virtual_children(ctx, info->node, fsuid, false, !!(cur->flags & NM_CUR_DEDUPE), cur);
        return 0;
    }
    return nm_iterate_view(file, ctx, real_file ? real_file->f_op : NULL, info->node, false, info->opaque,
                           fsuid, uid_blocked);
}

static struct dentry *nm_dir_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    struct nm_inode_info *info = dir->i_private;
    struct nm_rule_info rule_info = {0};
    struct inode *r_dir;
    struct nm_node *node;
    uid_t fsuid;
    bool uid_blocked = false, found = false, have_uid = false;

    if (unlikely(!info))
        goto negative_dentry;

    rcu_read_lock();
    node = nm_find_child(READ_ONCE(info->node), dentry->d_name.name, dentry->d_name.len);
    if (node) {
        uid_blocked = nm_is_uid_blocked_rcu((fsuid = current_fsuid().val));
        have_uid = true;
        if (!uid_blocked) found = nm_resolve_rule_from_node(node, fsuid, &rule_info);
    }
    rcu_read_unlock();
    if (found) return nm_materialize_rule(dir, dentry, &rule_info, flags);

    if (info->opaque) {
        if (!have_uid) uid_blocked = nm_is_uid_blocked(current_fsuid().val);
        if (!uid_blocked) goto negative_dentry;
    }

    if (!info->r_path.dentry)
        goto negative_dentry;
    if (!(r_dir = info->r_inode) || !r_dir->i_op || !r_dir->i_op->lookup) return ERR_PTR(-EOPNOTSUPP);
    {
        struct dentry *backing;

        if (IS_ERR((backing = nm_lookup_one_len_unlocked(dentry->d_name.name, info->r_path.dentry, dentry->d_name.len))))
            return backing;
        if (d_is_negative(backing)) {
            dput(backing);
            goto negative_dentry;
        }
        if (nm_inode_is_virtual(d_inode(backing))) {
            dput(backing);
            return ERR_PTR(-ELOOP);
        }
        rule_info = (struct nm_rule_info){
            .r_path = { .mnt = mntget(info->r_path.mnt), .dentry = backing },
            .v_ino = d_inode(backing)->i_ino,
            .key = (unsigned long)backing,
            .backing_child = true,
        };
        return nm_materialize_rule(dir, dentry, &rule_info, flags);
    }

negative_dentry:
    nm_hijack_dentry_ops(dir, dentry, true);
    d_drop(dentry);
    return NULL;
}

/** xattr proxying **/
struct nm_xattr_proxy {
    struct xattr_handler fake;
    const struct xattr_handler *orig;
};

static int nm_xattr_get(const struct xattr_handler *handler, struct dentry *dentry, struct inode *inode, const char *name, void *buffer, size_t size FLAGS_ARG)
{
    struct nm_xattr_proxy *proxy = container_of(handler, struct nm_xattr_proxy, fake);
    if (nm_inode_is_virtual(inode)) {
        struct nm_inode_info *info = inode->i_private;
        if (unlikely(!info || !info->r_path.dentry)) return -ENODATA;
        return __vfs_getxattr(info->r_path.dentry, info->r_inode, xattr_full_name(handler, name), buffer, size FLAGS_VAL);
    }

    return proxy->orig->get(proxy->orig, dentry, inode, name, buffer, size FLAGS_VAL);
}

#ifdef NM_HAS_XATTR__GET
static int nm_xattr__get(const struct xattr_handler *handler, struct dentry *dentry,
                         struct inode *inode, const char *name, void *buffer, size_t size)
{
    struct nm_xattr_proxy *proxy = container_of(handler, struct nm_xattr_proxy, fake);
    if (nm_inode_is_virtual(inode)) {
        struct nm_inode_info *info = inode->i_private;
        if (unlikely(!info || !info->r_path.dentry)) return -ENODATA;
        return __vfs_getxattr(info->r_path.dentry, info->r_inode, xattr_full_name(handler, name), buffer, size);
    }

    if (proxy->orig->__get)
        return proxy->orig->__get(proxy->orig, dentry, inode, name, buffer, size);
    return proxy->orig->get(proxy->orig, dentry, inode, name, buffer, size);
}
#endif

static int nm_xattr_set(const struct xattr_handler *handler, IDMAP_ARG struct dentry *dentry,
                        struct inode *inode, const char *name, const void *buffer, size_t size, int flags)
{
    struct nm_xattr_proxy *proxy = container_of(handler, struct nm_xattr_proxy, fake);
    if (nm_inode_is_virtual(inode)) {
        struct nm_inode_info *info = inode->i_private;
        const char *full_name;

        if (unlikely(!info || !info->r_path.dentry)) return -ENODATA;
        if (sb_rdonly(info->r_inode->i_sb)) return -EROFS;
        full_name = xattr_full_name(handler, name);
        if (buffer)
            return vfs_setxattr(IDMAP_PATH(info->r_path) info->r_path.dentry, full_name, buffer, size, flags);
        return vfs_removexattr(IDMAP_PATH(info->r_path) info->r_path.dentry, full_name);
    }
    return proxy->orig->set(proxy->orig, IDMAP_CALL dentry, inode, name, buffer, size, flags);
}

/** Superblock hooks **/
static int nm_shutdown_sync_fs(struct super_block *sb, int wait)
{
    struct nm_sop *nm_sop = nm_get_nm_sop(smp_load_acquire(&sb->s_op));
    if (current->pid == 1) nm_shutdown_release();
    if (nm_sop && nm_sop->orig_sop && nm_sop->orig_sop->sync_fs)
        return nm_sop->orig_sop->sync_fs(sb, wait);
    return 0;
}

static int nm_encode_fh(struct inode *inode, __u32 *fh, int *max_len, struct inode *parent)
{
    struct nm_sop *nm_sop;
    if (nm_inode_is_virtual(inode)) return -ESTALE;
    nm_sop = nm_get_nm_sop(smp_load_acquire(&inode->i_sb->s_op));
    if (!nm_sop || !nm_sop->orig_export_op || !nm_sop->orig_export_op->encode_fh)
        return -EOPNOTSUPP;
    return nm_sop->orig_export_op->encode_fh(inode, fh, max_len, parent);
}

/** Dentry revalidation **/
static int nm_d_revalidate_wrapper(struct dentry *dentry, unsigned int flags) {
    return nm_d_revalidate_common(d_inode(READ_ONCE(dentry->d_parent)), &dentry->d_name, dentry, flags);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
    #define nm_d_revalidate_fn nm_d_revalidate_common
#else
    #define nm_d_revalidate_fn nm_d_revalidate_wrapper
#endif

static const struct dentry_operations nm_dops = {
    .d_revalidate = nm_d_revalidate_fn,
    .d_weak_revalidate = nm_d_revalidate_wrapper,
};

/** Ops tables **/
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static const struct file_operations nm_file_fops_mmap_prepare = {
    .owner = THIS_MODULE,
    .llseek = nm_llseek,
    .open = nm_open,
    .release = nm_release,
    .read_iter = nm_read_iter,
    .write_iter = nm_write_iter,
    .mmap_prepare = generic_file_mmap_prepare,
    .unlocked_ioctl = nm_unlocked_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = nm_compat_ioctl,
#endif
    .splice_read = nm_splice_read,
    .splice_write = nm_splice_write,
    .fsync = nm_fsync,
};
#endif

static const struct file_operations nm_file_fops = {
    .owner = THIS_MODULE,
    .llseek = nm_llseek,
    .open = nm_open,
    .release = nm_release,
    .read_iter = nm_read_iter,
    .write_iter = nm_write_iter,
    .mmap = generic_file_mmap,
    .unlocked_ioctl = nm_unlocked_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = nm_compat_ioctl,
#endif
    .splice_read = nm_splice_read,
    .splice_write = nm_splice_write,
    .fsync = nm_fsync,
};

static const struct inode_operations nm_file_iops = {
    .getattr = nm_getattr,
    .setattr = nm_setattr,
    .listxattr = nm_listxattr,
    .get_link = nm_get_link,
};

static const struct file_operations nm_dir_fops = {
    .owner = THIS_MODULE,
    .open = nm_open,
    .release = nm_release,
    .llseek = nm_dir_llseek,
    .read = generic_read_dir,
    .iterate_shared = nm_dir_iterate_dir,
#if defined(NM_HAS_ITERATE)
    .iterate = nm_dir_iterate_dir,
#endif
};

static const struct inode_operations nm_dir_iops = {
    .lookup = nm_dir_lookup,
    .getattr = nm_getattr,
    .setattr = nm_setattr,
    .listxattr = nm_listxattr,
};

/* --- Hijacking Management --- */

static void nm_install_export_hook(struct nm_sop *nm_sop)
{
    struct super_block *sb = nm_sop->sb;
    if (!sb->s_export_op || !sb->s_export_op->encode_fh || nm_sop->orig_export_op) return;
    nm_sop->orig_export_op = sb->s_export_op;
    nm_sop->fake_export_op = *sb->s_export_op;
    nm_sop->fake_export_op.encode_fh = nm_encode_fh;
    smp_store_release(&sb->s_export_op, &nm_sop->fake_export_op);
    nm_debug("export_ops hijacked for dev: 0x%x\n", sb->s_dev);
}

static int nm_hijack_superblock(struct super_block *sb, bool with_xattr)
{
    struct nm_sop *nm_sop = nm_get_nm_sop(smp_load_acquire(&sb->s_op));
    lockdep_assert_held(&nm_mutex);

    if (!nm_sop) {
        if (!with_xattr && (sb_rdonly(sb) || nm_is_pseudo_fs(sb))) return 0;
        bool kernfs = with_xattr && nm_is_kernfs(sb);
        if (kernfs) {
            list_for_each_entry(nm_sop, &nm_sb_list, list)
                if (nm_sop->sb == sb) return 0;
        }
        if (!(nm_sop = kzalloc(sizeof(*nm_sop), GFP_KERNEL))) return -ENOMEM;
        nm_sop->orig_sop = sb->s_op;
        nm_sop->sb = sb;
        if (!kernfs) {
            nm_sop->fake_sop = *sb->s_op;
            nm_sop->fake_sop.put_super = nm_hijacked_put_super;
            if (with_xattr) {
                nm_sop->fake_sop.drop_inode = nm_hijacked_drop_inode;
                nm_sop->fake_sop.evict_inode = nm_hijacked_evict_inode;
            }
            if (!sb_rdonly(sb) && !nm_is_pseudo_fs(sb))
                nm_sop->fake_sop.sync_fs = nm_shutdown_sync_fs;
            smp_store_release(&sb->s_op, &nm_sop->fake_sop);
            if (with_xattr) nm_install_export_hook(nm_sop);
        }
        list_add_tail_rcu(&nm_sop->list, &nm_sb_list);
        nm_debug("Superblock successfully hijacked for dev: 0x%x\n", sb->s_dev);
    } else if (!with_xattr || nm_sop->fake_xattr) {
        return 0;
    } else {
        WRITE_ONCE(nm_sop->fake_sop.drop_inode, nm_hijacked_drop_inode);
        WRITE_ONCE(nm_sop->fake_sop.evict_inode, nm_hijacked_evict_inode);
        nm_install_export_hook(nm_sop);
    }

    if (with_xattr && sb->s_xattr) {
        const struct xattr_handler **new_array;
        struct nm_xattr_proxy *proxies;
        int count = 0;

        while (sb->s_xattr[count]) count++;
        if (!(new_array = kmalloc((count + 1) * sizeof(void *) + (count * sizeof(*proxies)), GFP_KERNEL))) return -ENOMEM;
        proxies = (void *)(new_array + count + 1);
        new_array[count] = NULL;
        for (int i = 0; i < count; i++) {
            proxies[i].orig = sb->s_xattr[i];
            proxies[i].fake = *sb->s_xattr[i];
            if (proxies[i].fake.get) proxies[i].fake.get = nm_xattr_get;
#ifdef NM_HAS_XATTR__GET
            if (proxies[i].fake.__get) proxies[i].fake.__get = nm_xattr__get;
#endif
            if (proxies[i].fake.set) proxies[i].fake.set = nm_xattr_set;
            new_array[i] = &proxies[i].fake;
        }
        nm_sop->orig_xattr = (const struct xattr_handler **)sb->s_xattr;
        nm_sop->fake_xattr = new_array;
        smp_store_release((const struct xattr_handler ***)&sb->s_xattr, new_array);
        nm_debug("xattr handlers successfully hijacked for dev: 0x%x\n", sb->s_dev);
    }

    return 0;
}

#ifndef NM_HAS_GETATTR_REQUEST_MASK
static int nm_hijacked_getattr(struct vfsmount *mnt, struct dentry *dentry, struct kstat *stat)
#else
static int nm_hijacked_getattr(IDMAP_ARG const struct path *path, struct kstat *stat, u32 request_mask, unsigned int query_flags)
#endif
{
#ifdef NM_HAS_GETATTR_REQUEST_MASK
    struct dentry *dentry = path->dentry;
#endif
    struct inode *inode = d_backing_inode(dentry);
    struct nm_dir_ops *ops;
    struct nm_node *node;
    int res;

    bool flagged = false, held = false;

    rcu_read_lock();
    ops = nm_get_nm_iop(rcu_dereference(inode->i_op));
    node = ops ? rcu_dereference(ops->node) : NULL;
    if (node && (READ_ONCE(node->flags) & NM_NODE_DIR_DELTA)) {
        flagged = atomic_inc_not_zero(&node->refs);
        if (flagged)
            held = true;
    }
    if (node && !flagged) {
        held = atomic_inc_not_zero(&node->refs);
        if (held && (READ_ONCE(node->flags) & NM_NODE_DIR_DELTA))
            flagged = true;
    }
    rcu_read_unlock();
    if (!ops || !ops->orig_iop || !ops->orig_iop->getattr) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
        generic_fillattr(IDMAP_CALL request_mask, inode, stat);
#else
        generic_fillattr(IDMAP_CALL inode, stat);
#endif
        res = 0;
    } else {
#ifndef NM_HAS_GETATTR_REQUEST_MASK
        res = ops->orig_iop->getattr(mnt, dentry, stat);
#else
        res = ops->orig_iop->getattr(IDMAP_PATH(*path) path, stat, request_mask, query_flags);
#endif
    }
    {
        bool nlink_done = false;

        if (likely(res == 0) && held && S_ISDIR(inode->i_mode)) {
            struct nm_dir_snap *ss = nm_snap_acquire(node);

            if (ss) {
                uid_t fsuid = current_fsuid().val;
                bool blocked = nm_is_uid_blocked(fsuid);
                bool opaque = false, use_delta = flagged && !blocked;
                u32 fin;
                s32 delta = 0;

                if (!blocked && (READ_ONCE(node->flags) & NM_NODE_HAS_OPAQUE)) {
                    rcu_guard();
                    struct nm_rule *self = nm_select_rule(node, fsuid);

                    opaque = self && (self->flags & NM_FLAG_OPAQUE);
                }
                nm_snap_sample(node, ss, fsuid, true, opaque, blocked, &fin,
                               use_delta ? &delta : NULL);
                stat->size = fin;
                if (use_delta) {
                    nm_nlink_from_delta(stat, opaque, delta);
                    nlink_done = true;
                }
                nm_snap_put(ss);
            }
        }
        if (likely(res == 0) && flagged && S_ISDIR(inode->i_mode) && !nlink_done)
            nm_apply_dir_nlink(stat, node, current_fsuid().val, true);
    }
    if (held) nm_node_put(node);
    return res;
}

static inline int nm_hijack_dir_ops(struct nm_node *node, struct inode *inode)
{
    const struct inode_operations *iop = smp_load_acquire(&inode->i_op);
    const struct file_operations *fop = smp_load_acquire(&inode->i_fop);
    struct nm_dir_ops *ops = nm_get_nm_iop(iop);
    int err;

    if (!ops) ops = nm_get_nm_fop(fop);
    if (ops) {
        struct nm_node *old = rcu_dereference_protected(ops->node, lockdep_is_held(&nm_mutex));
        if (old == node) return 0;
        if (old && !rcu_access_pointer(old->children) && !rcu_access_pointer(old->rules)) {
            atomic_inc(&node->refs);
            old = xchg(&ops->node, node);
            nm_node_put(old);
            return 0;
        }
        return -EBUSY;
    }
    bool iterate = fop && (fop->iterate_shared
#if defined(NM_HAS_ITERATE)
        || fop->iterate
#endif
    );

    if (!iop && !iterate) return -EOPNOTSUPP;
    if (!(ops = kmalloc(sizeof(*ops), GFP_KERNEL))) return -ENOMEM;
    if ((err = nm_hijack_superblock(inode->i_sb, true))) {
        kfree(ops);
        return err;
    }

    ops->orig_iop = iop;
    ops->orig_fop = fop;
    ops->orig_dops = NULL;
    ops->node = node;
    ops->sb_pseudo = nm_is_pseudo_fs(inode->i_sb);
    if (iop) {
        ops->fake_iop = *iop;
        ops->fake_iop.lookup = nm_hijacked_lookup;
        ops->fake_iop.unlink = nm_hijacked_unlink;
        ops->fake_iop.rename = nm_hijacked_rename;
        ops->fake_iop.rmdir  = nm_hijacked_rmdir;
        if (iop->link) ops->fake_iop.link = nm_hijacked_link;
        ops->fake_iop.getattr = nm_hijacked_getattr;
    }
    if (fop) {
        ops->fake_fop = *fop;
        ops->fake_fop.owner = THIS_MODULE;
        ops->fake_fop.release = nm_hijacked_dir_release;
        if (iterate && fop->llseek) ops->fake_fop.llseek = nm_hijacked_dir_llseek;
        if (fop->iterate_shared) ops->fake_fop.iterate_shared = nm_hijacked_iterate_dir;
#if defined(NM_HAS_ITERATE)
        if (fop->iterate) ops->fake_fop.iterate = nm_hijacked_iterate_dir;
#endif
    }
    atomic_inc(&node->refs);
    if (iop) smp_store_release(&inode->i_op, &ops->fake_iop);
    if (fop) smp_store_release(&inode->i_fop, &ops->fake_fop);

    nm_debug("Successfully hijacked VFS ops for parent dir (ino: %lu)\n", (unsigned long)inode->i_ino);
    return 0;
}

#define DCACHE_OPS (DCACHE_OP_HASH | DCACHE_OP_COMPARE | DCACHE_OP_DELETE | DCACHE_OP_PRUNE | DCACHE_OP_REAL)

static void nm_hijack_dentry_ops(struct inode *dir, struct dentry *dentry, bool injected)
{
    const struct dentry_operations *orig, *current_orig;
    struct nm_dir_ops *iop;
    typeof(dentry->d_flags) new_flags;

    if (unlikely(!dentry || !dir)) return;
    if (likely(READ_ONCE(dentry->d_op) == &nm_dops)) return;
    iop = nm_get_nm_iop(smp_load_acquire(&dir->i_op));
    orig = READ_ONCE(dentry->d_op);
    if (unlikely(!injected && !iop && orig) || nm_is_our_dops(iop, orig)) return;

    spin_lock(&dentry->d_lock);
    orig = dentry->d_op;
    if (nm_is_our_dops(iop, orig)) {
        spin_unlock(&dentry->d_lock);
        return;
    }

    if (injected || !orig) {
        new_flags = dentry->d_flags & ~DCACHE_OPS;
        new_flags |= (DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE);
        dentry->d_op = &nm_dops;
        smp_store_release(&dentry->d_flags, new_flags);
    } else if (iop) {
        if (unlikely((current_orig = smp_load_acquire(&iop->orig_dops)) != orig)) {
            if (!current_orig && cmpxchg(&iop->orig_dops, NULL, NM_DOP_INITIALIZING) == NULL) {
                iop->fake_dops = *orig;
                iop->fake_dops.d_revalidate = nm_d_revalidate_fn;
                smp_store_release(&iop->orig_dops, orig);
            } else {
                while (smp_load_acquire(&iop->orig_dops) == NM_DOP_INITIALIZING) cpu_relax();
            }
        }
        new_flags = dentry->d_flags | DCACHE_OP_REVALIDATE;
        dentry->d_op = &iop->fake_dops;
        smp_store_release(&dentry->d_flags, new_flags);
    }

    spin_unlock(&dentry->d_lock);
}

static void nm_clear_dops_sb(struct super_block *sb)
{
    struct inode *inode;
    struct dentry *dentry;
    spin_lock(&sb->s_inode_list_lock);
    list_for_each_entry(inode, &sb->s_inodes, i_sb_list) {
        bool is_virtual = nm_inode_is_virtual(inode);
        spin_lock(&inode->i_lock);
        for_each_alias(dentry, inode) {
            const struct dentry_operations *dop, *orig = NULL;
            spin_lock(&dentry->d_lock);
            dop = dentry->d_op;
            if (dop && dop->d_revalidate == nm_d_revalidate_fn) {
                if (dop != &nm_dops)
                    orig = nm_get_orig_dops(container_of(dop, struct nm_dir_ops, fake_dops));
                if (orig) {
                    dentry->d_op = orig;
                    if (!orig->d_revalidate)
                        dentry->d_flags &= ~DCACHE_OP_REVALIDATE;
                } else {
                    dentry->d_op = NULL;
                    dentry->d_flags &= ~(DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE |
                                         DCACHE_OPS | DCACHE_DONTCACHE);
                }
            }
            spin_unlock(&dentry->d_lock);

            if (is_virtual)
                d_drop(dentry);
        }
        spin_unlock(&inode->i_lock);
    }
    spin_unlock(&sb->s_inode_list_lock);
}

static void nm_sop_rcu_free(struct rcu_head *head)
{
    struct nm_sop *nm_sop = container_of(head, struct nm_sop, rcu);
    kfree(nm_sop->fake_xattr);
    kfree(nm_sop);
}

static void nm_unhook_superblock_locked(struct nm_sop *nm_sop)
{
    struct super_block *sb = nm_sop->sb;

    if (READ_ONCE(sb->s_op) == &nm_sop->fake_sop)
        smp_store_release(&sb->s_op, nm_sop->orig_sop);
    if (nm_sop->orig_export_op && READ_ONCE(sb->s_export_op) == &nm_sop->fake_export_op)
        smp_store_release(&sb->s_export_op, nm_sop->orig_export_op);
    if (nm_sop->fake_xattr && READ_ONCE(sb->s_xattr) == nm_sop->fake_xattr)
        smp_store_release((const struct xattr_handler ***)&sb->s_xattr, nm_sop->orig_xattr);
    list_del_rcu(&nm_sop->list);
    call_rcu(&nm_sop->rcu, nm_sop_rcu_free);
}

static void nm_restore_superblocks(void)
{
    struct nm_sop *nm_sop, *tmp;
    struct inode *inode;
    list_for_each_entry_safe(nm_sop, tmp, &nm_sb_list, list) {
        struct super_block *sb = nm_sop->sb;

        nm_clear_dops_sb(sb);
        shrink_dcache_sb(sb);
        spin_lock(&sb->s_inode_list_lock);
        list_for_each_entry(inode, &sb->s_inodes, i_sb_list)
            nm_destroy_hijacked_inode(inode);
        spin_unlock(&sb->s_inode_list_lock);
        nm_unhook_superblock_locked(nm_sop);
        nm_debug("Successfully cured superblock for dev: 0x%x\n", sb->s_dev);
    }
}

/*** Module Management ***/

/** Allocations **/
static struct nm_child_array *nm_alloc_child_array(int count)
{
    u16 slots = nm_child_slots_for(count);
    size_t sz = ALIGN(sizeof(struct nm_child_array) + slots * sizeof(u32), 8) + count * sizeof(struct nm_child);
    struct nm_child_array *array = kmalloc(sz, GFP_KERNEL);
    if (array) {
        u32 gen;

        do {
            gen = (u32)atomic_inc_return(&nm_child_gen_ctr);
        } while (!gen);
        array->count = count;
        array->bucket_slots = slots;
        array->gen = gen;
    }
    return array;
}

static struct nm_rule_array *nm_alloc_rule_array(int count)
{
    struct nm_rule_array *arr = kmalloc(sizeof(struct nm_rule_array) + count * sizeof(struct nm_rule), GFP_KERNEL);
    if (arr) arr->count = count;
    return arr;
}

static struct nm_node *nm_alloc_node(const char *path, u16 len, u32 hash)
{
    struct nm_node *node = kzalloc(sizeof(*node) + len + 1, GFP_KERNEL);
    if (!node) return ERR_PTR(-ENOMEM);

    atomic_set(&node->refs, 1);
    memcpy(node->path, path, len);
    node->path_len = len;
    node->path_hash = hash;
    node->v_ino = hash & 0xFFFFFF;
    if (!node->v_ino) node->v_ino = 1;
    return node;
}

/** Child array operations **/
static void nm_rebuild_children(struct nm_child_array *array, struct nm_child_array *old, struct nm_child extra, int skip)
{
    int count = old ? old->count : 0;
    struct nm_child *entries = nm_entries(array);
    u16 b;

    if (!array->bucket_slots) {
        int at = 0;
        for (int i = 0; i < count; i++)
            if (i != skip) entries[at++] = nm_entries(old)[i];
        if (extra.node) entries[at] = extra;
        return;
    }

    memset(array->starts, 0, array->bucket_slots * sizeof(u32));
    for (int i = 0; i < count; i++)
        if (i != skip) array->starts[nm_child_bucket(array, nm_entries(old)[i].hash)]++;
    if (extra.node) array->starts[nm_child_bucket(array, extra.hash)]++;

    for (b = 1; b < array->bucket_slots; b++)
        array->starts[b] += array->starts[b - 1];

    for (int i = count - 1; i >= 0; i--) {
        if (i == skip) continue;
        struct nm_child *child = &nm_entries(old)[i];
        entries[--array->starts[nm_child_bucket(array, child->hash)]] = *child;
    }
    if (extra.node)
        entries[--array->starts[nm_child_bucket(array, extra.hash)]] = extra;
}

static bool nm_rules_need_readdir(struct nm_node *node, struct nm_rule_array *rules)
{
    if (!rules) return false;
    for (int i = 0; i < rules->count; i++)
        if (nm_rule_needs_readdir(node, &rules->rules[i])) return true;
    return false;
}

static inline bool nm_node_needs_proxy(struct nm_node *node, struct nm_rule_array *rules)
{
    bool known;
    if (!rules) return false;
    known = (node->flags & NM_NODE_STOCK_ABSENT) ||
            ((node->flags & NM_NODE_STOCK_EXISTS) && (node->flags & NM_NODE_STOCK_SAME_TYPE) &&
             node->v_ino == node->stock_ino);
    for (int i = 0; i < rules->count; i++) {
        struct nm_rule *r = &rules->rules[i];
        if (r->flags & NM_FLAG_WHITEOUT) {
            if (!(node->flags & NM_NODE_STOCK_ABSENT)) return true;
            continue;
        }
        if ((r->flags & NM_FLAG_IS_DIR) && !known) return true;
        if (r->r_path.dentry) {
            struct inode *inode = d_backing_inode(r->r_path.dentry);
            if (inode && !S_ISREG(inode->i_mode) && !known) return true;
            if (!known && nm_rule_needs_readdir(node, r)) return true;
        }
    }
    return false;
}

static void nm_put_pinned_path_locked(struct nm_node *node)
{
    if (node->pinned_path.dentry) {
        struct path pinned = node->pinned_path;
        node->pinned_path = (struct path){ .mnt = NULL, .dentry = NULL };
        path_put(&pinned);
    }
}

static bool nm_child_dir_affects(struct nm_node *n, struct nm_rule_array *r)
{
    if (!r || !r->count) return false;
    if ((n->flags & NM_NODE_STOCK_EXISTS) && n->stock_dtype == DT_DIR) return true;
    for (int i = 0; i < r->count; i++)
        if (!(r->rules[i].flags & NM_FLAG_WHITEOUT) && r->rules[i].d_type == DT_DIR)
            return true;
    return false;
}

static void nm_capture_stock_time(struct nm_node *node, struct inode *si)
{
    if (!si || nm_inode_is_virtual(si)) return;
    node->stock_time = ((u64)(u32)nm_inode_mtime_sec(si) << 32) | (u32)nm_inode_mtime_nsec(si);
    smp_store_release(&node->stock_flags, READ_ONCE(node->stock_flags) | NM_STOCKF_TIME);
}

static void nm_capture_ancestor_epoch(struct nm_node *node)
{
    struct nm_node *p;

    if (smp_load_acquire(&node->stock_flags) & NM_STOCKF_TIME) return;
    for (p = node->parent; p; p = p->parent) {
        struct inode *pi;

        if (!p->pinned_path.dentry) continue;
        pi = d_backing_inode(p->pinned_path.dentry);
        if (pi && !nm_inode_is_virtual(pi) && nm_is_erofs_sb(pi->i_sb)) {
            nm_capture_stock_time(node, pi);
            return;
        }
    }
}

static void nm_capture_stock_meta(struct nm_node *node, struct inode *si, const struct path *spath)
{
    u8 flags;

    if (!si || nm_inode_is_virtual(si)) return;
    nm_capture_stock_time(node, si);
    node->stock_ug = ((u64)(u32)from_kuid(&init_user_ns, si->i_uid) << 32) |
                     (u32)from_kgid(&init_user_ns, si->i_gid);
    node->stock_blocks = si->i_blocks > (u64)UINT_MAX ? UINT_MAX : (u32)si->i_blocks;
    flags = READ_ONCE(node->stock_flags) | NM_STOCKF_UG | NM_STOCKF_BLOCKS;
    if (spath && nm_is_erofs_sb(si->i_sb) && si->i_op && si->i_op->getattr) {
        struct kstat tmp;
        int r;

        memset(&tmp, 0, sizeof(tmp));
#ifndef NM_HAS_GETATTR_REQUEST_MASK
        r = si->i_op->getattr(spath->mnt, spath->dentry, &tmp);
#else
        r = si->i_op->getattr(IDMAP_PATH(*spath) spath, &tmp, STATX_BASIC_STATS, 0);
#endif
        if (!r) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
            if (tmp.attributes & STATX_ATTR_COMPRESSED)
                flags |= NM_STOCKF_COMPRESSED;
#endif
        }
    }
    smp_store_release(&node->stock_flags, flags);
}

static void nm_snapshot_stock_locked(struct nm_node *node)
{
    struct nm_node *parent = node->parent;
    struct nm_dir_ops *ops;
    struct inode *pi, *si;
    struct qstr q;
    struct dentry *d, *res;

    if (!parent) return;
    if (node->flags & (NM_NODE_STOCK_EXISTS | NM_NODE_STOCK_ABSENT)) {
        nm_capture_ancestor_epoch(node);
        return;
    }
    if (!parent->pinned_path.dentry) {
        nm_capture_ancestor_epoch(node);
        return;
    }
    pi = d_backing_inode(parent->pinned_path.dentry);
    if (!pi || nm_inode_is_virtual(pi)) return;
    ops = nm_get_dir_ops(pi);
    if (!ops || !ops->orig_iop || !ops->orig_iop->lookup) return;
    q.name = nm_node_name(node);
    q.len = node->name_len;
    q.hash = full_name_hash(parent->pinned_path.dentry, q.name, q.len);
    res = NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 7, 0)
    if (!inode_trylock(pi)) return;
    {
        DECLARE_WAIT_QUEUE_HEAD_ONSTACK(wq);

        d = d_alloc_parallel(parent->pinned_path.dentry, &q, &wq);
        if (!IS_ERR(d) && d_in_lookup(d)) {
            res = ops->orig_iop->lookup(pi, d, 0);
            d_lookup_done(d);
            if (res) {
                dput(d);
                d = res;
            }
        }
        inode_unlock(pi);
    }
#else
    if (!mutex_trylock(&pi->i_mutex)) return;
    d = d_alloc(parent->pinned_path.dentry, &q);
    if (!IS_ERR(d) && d) {
        res = ops->orig_iop->lookup(pi, d, 0);
        if (res && !IS_ERR(res)) {
            dput(d);
            d = res;
        }
    }
    mutex_unlock(&pi->i_mutex);
#endif
    if (!d) return;
    if (IS_ERR(d)) {
        if (PTR_ERR(d) == -ENOENT) {
            node->flags |= NM_NODE_STOCK_ABSENT;
            nm_capture_stock_time(node, pi);
        }
        return;
    }
    if (IS_ERR(res)) {
        if (PTR_ERR(res) == -ENOENT) {
            node->flags |= NM_NODE_STOCK_ABSENT;
            nm_capture_stock_time(node, pi);
        }
        dput(d);
        return;
    }
    si = d_inode(d);
    if (si && !nm_inode_is_virtual(si)) {
        struct path spath = { .mnt = parent->pinned_path.mnt, .dentry = d };

        node->stock_dtype = nm_mode_to_dtype(si->i_mode);
        node->stock_ino = si->i_ino;
        node->flags |= NM_NODE_STOCK_EXISTS;
        nm_capture_stock_meta(node, si, &spath);
    } else if (!si) {
        node->flags |= NM_NODE_STOCK_ABSENT;
        nm_capture_stock_time(node, pi);
    }
    dput(d);
}

static void nm_node_dir_delta_recompute(struct nm_node *node)
{
    struct nm_rule_array *rules = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex));
    struct nm_child_array *children = rcu_dereference_protected(node->children, lockdep_is_held(&nm_mutex));
    bool delta = false;
    int i;

    if (rules) {
        for (i = 0; i < rules->count; i++) {
            if (rules->rules[i].flags & NM_FLAG_OPAQUE) delta = true;
        }
    }
    if (!delta && children) {
        struct nm_child *entries = nm_entries(children);
        u32 j;

        for (j = 0; j < (u32)children->count; j++) {
            struct nm_node *c = entries[j].node;

            if (nm_child_dir_affects(c, rcu_dereference_protected(c->rules, lockdep_is_held(&nm_mutex)))) {
                delta = true;
                break;
            }
        }
    }
    if (delta)
        node->flags |= NM_NODE_DIR_DELTA;
    else
        node->flags &= ~NM_NODE_DIR_DELTA;
}

static void nm_publish_child_view_locked(struct nm_node *node, struct nm_child_array *children)
{
    struct nm_child_array *old = rcu_dereference_protected(node->children, lockdep_is_held(&nm_mutex));
    rcu_assign_pointer(node->children, children);
    if (!children) {
        WRITE_ONCE(node->readdir_count, 0);
        WRITE_ONCE(node->needs_proxy_count, 0);
        nm_put_pinned_path_locked(node);
    }
    node->flags &= ~NM_NODE_NO_LEX_SNAP;
    nm_node_dir_delta_recompute(node);
    if (old) kfree_rcu(old, rcu);
}

static int nm_inject_child_locked(struct nm_node *parent, struct nm_node *child_node, const char *name, size_t name_len)
{
    struct nm_child_array *array, *old = rcu_dereference_protected(parent->children, lockdep_is_held(&nm_mutex));
    int count = old ? old->count : 0;

    if (unlikely(!name_len || name_len > NAME_MAX)) return -EINVAL;
    if (nm_find_child(parent, name, name_len)) return -EEXIST;
    child_node->name_len = name_len;
    struct nm_child child = { .node = child_node, .hash = nm_name_hash(name, name_len) };
    child_node->name_hash = (u16)child.hash;

    if (!(array = nm_alloc_child_array(count + 1))) return -ENOMEM;
    if (old && old->bucket_slots && array->bucket_slots == old->bucket_slots) {
        u32 bucket = nm_child_bucket(array, child.hash), pos = old->starts[bucket + 1];
        u16 i;
        for (i = 0; i <= bucket; i++) array->starts[i] = old->starts[i];
        for (; i < array->bucket_slots; i++) array->starts[i] = old->starts[i] + 1;
        memcpy(nm_entries(array), nm_entries(old), pos * sizeof(struct nm_child));
        nm_entries(array)[pos] = child;
        memcpy(nm_entries(array) + pos + 1, nm_entries(old) + pos, (count - pos) * sizeof(struct nm_child));
    } else nm_rebuild_children(array, old, child, -1);

    WRITE_ONCE(child_node->parent, parent);
    atomic_inc(&parent->refs);
    if (nm_rules_need_readdir(child_node, rcu_dereference_protected(child_node->rules, lockdep_is_held(&nm_mutex))))
        WRITE_ONCE(parent->readdir_count, parent->readdir_count + 1);
    if (nm_node_needs_proxy(child_node, rcu_dereference_protected(child_node->rules, lockdep_is_held(&nm_mutex))))
        WRITE_ONCE(parent->needs_proxy_count, parent->needs_proxy_count + 1);
    nm_publish_child_view_locked(parent, array);
    return 0;
}

static struct nm_node *nm_delete_child_locked(struct nm_node *node, bool clear)
{
    struct nm_node *parent = node->parent;
    struct nm_child_array *old, *array = NULL;

    if (!parent) return NULL;
    if (!(old = rcu_dereference_protected(parent->children, lockdep_is_held(&nm_mutex)))) return parent;
    if (!clear) {
        u32 bucket = 0;
        int pos = 0, end = old->count;
        if (old->bucket_slots) {
            bucket = nm_child_bucket(old, node->name_hash);
            pos = old->starts[bucket];
            end = old->starts[bucket + 1];
        }
        for (; pos < end && nm_entries(old)[pos].node != node; pos++) {}
        if (pos == end) return parent;
        if (old->count > 1) {
            int new_count = old->count - 1;
            if (!(array = nm_alloc_child_array(new_count))) return ERR_PTR(-ENOMEM);
            if (array->bucket_slots && array->bucket_slots == old->bucket_slots) {
                u16 i;
                for (i = 0; i <= bucket; i++) array->starts[i] = old->starts[i];
                for (; i < array->bucket_slots; i++) array->starts[i] = old->starts[i] - 1;
                memcpy(nm_entries(array), nm_entries(old), pos * sizeof(struct nm_child));
                memcpy(nm_entries(array) + pos, nm_entries(old) + pos + 1, (new_count - pos) * sizeof(struct nm_child));
            } else nm_rebuild_children(array, old, (struct nm_child){0}, pos);
        }
    }
    nm_publish_child_view_locked(parent, array);
    if (array && nm_rules_need_readdir(node, rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex))))
        WRITE_ONCE(parent->readdir_count, parent->readdir_count - 1);
    if (array && nm_node_needs_proxy(node, rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex))))
        WRITE_ONCE(parent->needs_proxy_count, parent->needs_proxy_count - 1);
    return parent;
}

/** Node / Rules array management **/

static struct nm_node *nm_find_node(const char *path, u16 len, u32 hash)
{
    struct nm_node *node;
    hash_for_each_possible(nm_nodes_ht, node, ht_node, hash) {
        if (node->path_hash == hash && node->path_len == len && !memcmp(node->path, path, len)) return node;
    }
    return NULL;
}

static void nm_resolve_anchor_locked(struct nm_node *node)
{
    struct path anchor;
    struct inode *inode;

    if (kern_path(node->path, LOOKUP_FOLLOW, &anchor)) return;
    inode = d_backing_inode(anchor.dentry);
    if (!S_ISDIR(inode->i_mode)) {
        path_put(&anchor);
        return;
    }

    node->v_ino = inode->i_ino;
    if (!nm_inode_is_virtual(inode)) node->flags |= NM_NODE_HAS_ANCHOR;
    d_drop(anchor.dentry);
    path_put(&anchor);
}

static struct nm_rule_array nm_virtual_parent_rules = {
    .count = 1,
    .rules = { { .flags = NM_FLAG_IS_DIR | NM_FLAG_VIRTUAL_DIR, .d_type = DT_DIR } },
};

static void nm_publish_rules_locked(struct nm_node *node, struct nm_rule_array *array, struct nm_rule_array *old)
{
    struct nm_node *parent = node->parent;
    struct inode *pi = parent && parent->pinned_path.dentry ? d_backing_inode(parent->pinned_path.dentry) : NULL;
    bool supported = pi && nm_is_native_fs_supported(pi->i_sb);
    bool before, after, proxy_before, proxy_after;

    before = nm_rules_need_readdir(node, old);
    after = nm_rules_need_readdir(node, array);
    proxy_before = nm_node_needs_proxy(node, old);

    if (!array) {
        node->flags &= ~(NM_NODE_STOCK_EXISTS | NM_NODE_STOCK_ABSENT | NM_NODE_STOCK_SAME_TYPE | NM_NODE_NATIVE_FILE);
        WRITE_ONCE(node->stock_flags, 0);
    }

    if (array) nm_snapshot_stock_locked(node);
    if ((node->flags & NM_NODE_STOCK_EXISTS) && array) {
        bool same = true;
        for (int i = 0; i < array->count; i++) {
            struct nm_rule *r = &array->rules[i];
            u8 want;
            if (r->flags & NM_FLAG_WHITEOUT) continue;
            want = (r->flags & NM_FLAG_VIRTUAL_DIR) ? DT_DIR : r->d_type;
            if (want != node->stock_dtype) { same = false; break; }
        }
        if (same && supported) node->flags |= NM_NODE_STOCK_SAME_TYPE;
        else node->flags &= ~NM_NODE_STOCK_SAME_TYPE;
    }
    if (node->flags & NM_NODE_NATIVE_FILE) {
        bool nativable = array && !array->rules[0].flags && array->rules[0].r_path.dentry;
        if (nativable) {
            struct inode *bi = d_backing_inode(array->rules[0].r_path.dentry);
            nativable = bi && S_ISREG(bi->i_mode);
        }
        if (!nativable) node->flags &= ~NM_NODE_NATIVE_FILE;
    }
    proxy_after = nm_node_needs_proxy(node, array);

    if (parent && !before && after) WRITE_ONCE(parent->readdir_count, parent->readdir_count + 1);
    if (parent && !proxy_before && proxy_after) WRITE_ONCE(parent->needs_proxy_count, parent->needs_proxy_count + 1);
    rcu_assign_pointer(node->rules, array);
    nm_node_dir_delta_recompute(node);
    if (parent) nm_node_dir_delta_recompute(parent);
    if (parent && before && !after) WRITE_ONCE(parent->readdir_count, parent->readdir_count - 1);
    if (parent && proxy_before && !proxy_after) WRITE_ONCE(parent->needs_proxy_count, parent->needs_proxy_count - 1);
    if (old && old != &nm_virtual_parent_rules) nm_retire_array_locked(old);
    nm_view_epoch_bump();
}

static void nm_retire_array_locked(struct nm_rule_array *arr)
{
    arr->next = nm_retired_arrays;
    nm_retired_arrays = arr;
    schedule_work(&nm_reclaim_work);
}

static void nm_retire_node_locked(struct nm_node *node)
{
    struct nm_rule_array *array = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex));
    struct nm_dir_snap *snap = rcu_dereference_protected(node->snap, lockdep_is_held(&nm_mutex));

    nm_put_pinned_path_locked(node);
    RCU_INIT_POINTER(node->rules, NULL);
    RCU_INIT_POINTER(node->snap, NULL);
    nm_view_epoch_bump();
    if (snap) nm_snap_put(snap);
    node->flags &= ~NM_NODE_DIR_DELTA;
    node->next = nm_retired_nodes;
    nm_retired_nodes = node;
    if (array && array != &nm_virtual_parent_rules) nm_retire_array_locked(array);
    else schedule_work(&nm_reclaim_work);
}

static int nm_unlink_branch_locked(struct nm_node *node, bool keep_anchor)
{
    struct nm_node *top = node, *parent;
    while ((parent = top->parent)) {
        struct nm_child_array *ch = rcu_dereference_protected(parent->children, lockdep_is_held(&nm_mutex));
        struct nm_rule_array *rules = rcu_dereference_protected(parent->rules, lockdep_is_held(&nm_mutex));
        if (!ch || ch->count != 1) break;
        if (rules) {
            int i;
            for (i = 0; i < rules->count; i++)
                if (!(rules->rules[i].flags & NM_FLAG_VIRTUAL_DIR)) break;
            if (i < rules->count) break;
        }
        top = parent;
    }
    parent = nm_delete_child_locked(top, false);
    if (IS_ERR(parent)) return PTR_ERR(parent);
    for (;;) {
        parent = node->parent;
        if (node != top) nm_publish_child_view_locked(parent, NULL);
        if (keep_anchor) {
            WRITE_ONCE(node->parent, NULL);
            nm_node_put(parent);
            keep_anchor = false;
        } else {
            hash_del(&node->ht_node);
            nm_retire_node_locked(node);
        }
        if (node == top) break;
        node = parent;
     }
    return 0;
}

static void nm_drop_child_dentry(struct dentry *dir, const char *name, size_t len)
{
    struct dentry *d = nm_hash_and_lookup(dir, &(struct qstr)QSTR_INIT(name, len));
    if (d) { d_drop(d); dput(d); }
}

static int nm_open_native_dir(const char *path, struct path *out)
{
    int err = kern_path(path, LOOKUP_FOLLOW, out);
    if (err) return err;
    struct inode *inode = d_backing_inode(out->dentry);
    if (inode && !nm_inode_is_virtual(inode) && S_ISDIR(inode->i_mode))
        return 0;
    path_put(out);
    return -ENOTDIR;
}

static int nm_revert_to_anchor_locked(struct nm_node *node, struct nm_rule_array *old)
{
    struct nm_child_array *ch;
    struct path anchor;
    int err;

    RCU_INIT_POINTER(node->rules, NULL);
    err = nm_open_native_dir(node->path, &anchor);
    rcu_assign_pointer(node->rules, old);
    if (err) return err;
    err = nm_hijack_dir_ops(node, d_backing_inode(anchor.dentry));
    if (!err) err = nm_unlink_branch_locked(node, true);
    if (err) {
        d_drop(anchor.dentry);
        path_put(&anchor);
        return err;
    }
    nm_publish_rules_locked(node, NULL, old);
    nm_put_pinned_path_locked(node);
    node->pinned_path = anchor;
    nm_view_epoch_bump();
    ch = rcu_dereference_protected(node->children, lockdep_is_held(&nm_mutex));
    for (int i = 0; i < ch->count; i++) {
        struct nm_node *child = nm_entries(ch)[i].node;
        nm_drop_child_dentry(anchor.dentry, nm_node_name(child), child->name_len);
    }
    return 0;
}

static void nm_rule_array_free(struct nm_rule_array *arr)
{
    for (int i = 0; i < arr->count; i++) {
        if (arr->rules[i].r_path.dentry) path_put(&arr->rules[i].r_path);
    }
    kfree(arr);
}

static void nm_reclaim(struct work_struct *work)
{
    struct nm_rule_array *arrays;
    struct nm_node *nodes;
    mutex_lock(&nm_mutex);
    arrays = nm_retired_arrays;
    nodes = nm_retired_nodes;
    nm_retired_arrays = NULL;
    nm_retired_nodes = NULL;
    mutex_unlock(&nm_mutex);
    if (!arrays && !nodes) return;

    synchronize_rcu();
    while (arrays) {
        struct nm_rule_array *arr = arrays;
        arrays = arr->next;
        nm_rule_array_free(arr);
    }
    while (nodes) {
        struct nm_node *node = nodes;
        nodes = node->next;
        nm_node_put(node);
    }
}

static void nm_shutdown_release(void)
{
    if (READ_ONCE(nm_shutdown_released)) return;
    WRITE_ONCE(nm_shutdown_released, true);
    nm_clear_state(NM_CLEAR_UIDS | NM_CLEAR_RULES);
    flush_work(&nm_reclaim_work);
}


/** Rule preparation (validate from userspace) **/
static int nm_unwrap_virtual_backing(struct path *path)
{
    struct inode *inode = d_backing_inode(path->dentry);
    struct nm_inode_info *info;
    struct path backing;

    if (!nm_inode_is_virtual(inode)) return 0;
    info = READ_ONCE(inode->i_private);
    if (!info || !info->r_path.dentry || !info->r_path.mnt) return -EINVAL;

    backing = info->r_path;
    path_get(&backing);
    path_put(path);
    *path = backing;
    return 0;
}

static int nm_prepare_rule(const char *r_path, u32 flags, unsigned int uid, unsigned int uid_end,
                           unsigned int deny_start, unsigned int deny_end, struct nm_rule *out)
{
    if (flags & ~(NM_FLAG_VIRTUAL_DIR | NM_FLAG_WHITEOUT | NM_FLAG_OPAQUE)) return -EINVAL;
    if ((flags & NM_FLAG_WHITEOUT) && (flags & (NM_FLAG_VIRTUAL_DIR | NM_FLAG_OPAQUE))) return -EINVAL;
    bool backed = !(flags & (NM_FLAG_WHITEOUT | NM_FLAG_VIRTUAL_DIR));
    if (backed && !r_path) return -EINVAL;
    if (flags & NM_FLAG_VIRTUAL_DIR) flags |= NM_FLAG_IS_DIR;

    memset(out, 0, sizeof(*out));
    out->flags = flags;
    if (flags & NM_FLAG_VIRTUAL_DIR) out->d_type = DT_DIR;
    out->target_uid = uid;
    out->uid_end = uid_end;
    out->deny_start = deny_start;
    out->deny_end = deny_end;
    if (backed) {
        int err = kern_path(r_path, 0, &out->r_path);
        if (err) return err;
        err = nm_unwrap_virtual_backing(&out->r_path);
        if (err) {
            path_put(&out->r_path);
            return err;
        }
        struct inode *inode = d_backing_inode(out->r_path.dentry);
        if (!inode || nm_inode_is_virtual(inode) || (!S_ISDIR(inode->i_mode) && (flags & NM_FLAG_OPAQUE))) {
            path_put(&out->r_path);
            return -EINVAL;
        }
        if ((err = nm_hijack_superblock(out->r_path.dentry->d_sb, false))) {
            path_put(&out->r_path);
            return err;
        }
        if (S_ISDIR(inode->i_mode)) out->flags |= NM_FLAG_IS_DIR;
        out->d_type = nm_mode_to_dtype(inode->i_mode);
    }
    return 0;
}

static inline void nm_copy_rule(struct nm_rule *dst, const struct nm_rule *src)
{
    *dst = *src;
    if (dst->r_path.dentry) path_get(&dst->r_path);
}

static void nm_prepare_native_file(struct nm_node *node, struct nm_node *parent_node, const struct path *parent, const char *name)
{
    struct nm_rule_array *rules;
    bool record, nativable;
    bool supported = nm_is_native_fs_supported(parent->dentry->d_sb);

    if (READ_ONCE(node->parent) != parent_node) {
        node->flags &= ~(NM_NODE_STOCK_EXISTS | NM_NODE_STOCK_ABSENT | NM_NODE_STOCK_SAME_TYPE | NM_NODE_NATIVE_FILE);
        WRITE_ONCE(node->stock_flags, 0);
        nm_view_epoch_bump();
    }

    rules = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex));
    {
        struct inode *pi = d_backing_inode(parent->dentry);

        record = pi && !IS_ENCRYPTED(pi);
    }
    {
        bool emitting = false, has_whiteout = false, has_dir_rule = false;
        int i;

        if (rules) {
            for (i = 0; i < rules->count; i++) {
                if (rules->rules[i].flags & NM_FLAG_WHITEOUT) has_whiteout = true;
                else emitting = true;
                if (rules->rules[i].d_type == DT_DIR) has_dir_rule = true;
            }
        }
        nativable = rules && !rules->rules[0].flags && rules->rules[0].r_path.dentry &&
                    !rcu_access_pointer(parent_node->rules);
        if (nativable) {
            struct inode *bi = d_backing_inode(rules->rules[0].r_path.dentry);

            nativable = bi && S_ISREG(bi->i_mode);
        }
        if (!supported) {
            if (!has_whiteout && !has_dir_rule) return;
            nativable = false;
        }
        if (!record && !nativable) return;
        if (record && rules && !emitting && !has_whiteout) return;
    }

    struct path path;
    int err = vfs_path_lookup(parent->dentry, parent->mnt, name, 0, &path);
    if (err == -ENOENT) {
        if (record) {
            node->flags |= NM_NODE_STOCK_ABSENT;
            nm_capture_ancestor_epoch(node);
            nm_view_epoch_bump();
        }
        return;
    }
    if (err) return;

    struct inode *inode = d_backing_inode(path.dentry);
    if (path.dentry->d_parent == parent->dentry) {
        if (record) {
            u8 stock = nm_mode_to_dtype(inode->i_mode);
            bool same = true;
            node->stock_dtype = stock;
            node->stock_ino = inode->i_ino;
            if (inode->i_nlink == 1 && supported) node->v_ino = inode->i_ino;
            node->flags |= NM_NODE_STOCK_EXISTS;
            for (int i = 0; rules && i < rules->count; i++) {
                struct nm_rule *r = &rules->rules[i];
                u8 want;
                if (r->flags & NM_FLAG_WHITEOUT) continue;
                want = (r->flags & NM_FLAG_VIRTUAL_DIR) ? DT_DIR : r->d_type;
                if (want != stock) { same = false; break; }
            }
            if (same && supported) node->flags |= NM_NODE_STOCK_SAME_TYPE;
            else node->flags &= ~NM_NODE_STOCK_SAME_TYPE;
            nm_capture_stock_meta(node, inode, &path);
        }
        if (nativable && S_ISREG(inode->i_mode) && inode->i_nlink == 1) {
            node->v_ino = inode->i_ino;
            node->flags |= NM_NODE_NATIVE_FILE;
        }
        nm_view_epoch_bump();
    }
    path_put(&path);
}

/** Virtual topology generation **/
static int nm_generate_virtual_topology(struct nm_node *target, unsigned int uid)
{
    struct nm_node *anc, *child = target, *parent;
    struct hlist_node *h_tmp;
    int len = target->path_len, err = 0, vbase_len = 0;
    int slash = 0, p_len = 0;
    HLIST_HEAD(pending);

    for (int plen = len; plen > 1;) {
        slash = plen - 1;
        while (slash > 0 && target->path[slash] != '/') slash--;
        p_len = slash ? slash : 1;
        if ((anc = nm_find_node(target->path, p_len, nm_name_hash(target->path, p_len)))) {
            if (rcu_dereference_protected(anc->rules, lockdep_is_held(&nm_mutex)) == &nm_virtual_parent_rules)
                vbase_len = p_len;
            break;
        }
        plen = p_len;
    }

    while (len > 1) {
        slash = len - 1;
        while (slash > 0 && target->path[slash] != '/') slash--;
        p_len = slash ? slash : 1;
        const char *name = target->path + slash + 1;
        int name_len = len - slash - 1;
        u32 hash = nm_name_hash(target->path, p_len);

        if ((parent = nm_find_node(target->path, p_len, hash))) {
            struct nm_rule_array *prules = rcu_dereference_protected(parent->rules, lockdep_is_held(&nm_mutex));
            if (!prules) {
                if (!parent->pinned_path.dentry) { err = -ENOENT; break; }
                nm_prepare_native_file(child, parent, &parent->pinned_path, name);
                if (!(err = nm_hijack_dir_ops(parent, d_backing_inode(parent->pinned_path.dentry))) &&
                    !(err = nm_inject_child_locked(parent, child, name, name_len)))
                    nm_drop_child_dentry(parent->pinned_path.dentry, name, name_len);
                break;
            }

            struct nm_rule *rule = nm_select_rule(parent, uid);
            struct path anchor;
            bool have_anchor = false, parent_is_dir = !!(parent->flags & NM_NODE_HAS_ANCHOR);

            for (int i = 0; !parent_is_dir && i < prules->count; i++)
                if (prules->rules[i].flags & NM_FLAG_IS_DIR) parent_is_dir = true;
            if ((rule && !(rule->flags & NM_FLAG_IS_DIR)) || !parent_is_dir) { err = -ENOTDIR; break; }

            have_anchor = (parent->flags & NM_NODE_HAS_ANCHOR) && !nm_open_native_dir(parent->path, &anchor);
            if (have_anchor)
                nm_prepare_native_file(child, parent, &anchor, name);
            if (have_anchor && (err = nm_hijack_dir_ops(parent, d_backing_inode(anchor.dentry)))) {
                path_put(&anchor);
                break;
            }

            if (!(err = nm_inject_child_locked(parent, child, name, name_len)) && have_anchor)
                nm_drop_child_dentry(anchor.dentry, name, name_len);
            if (have_anchor) path_put(&anchor);
            break;
        }

        struct path path;
        int found = -ENOENT;
        if (!vbase_len) {
            char saved = target->path[p_len];
            target->path[p_len] = '\0';
            found = kern_path(target->path, LOOKUP_FOLLOW, &path);
            target->path[p_len] = saved;
        }
        if (!found) {
            struct inode *inode = d_backing_inode(path.dentry);
            struct nm_node *anchor = NULL;
            bool virtual = inode->i_op == &nm_dir_iops;
            bool anchor_fresh = false;
            if (!S_ISDIR(inode->i_mode)) {
                err = -ENOTDIR;
            } else if (virtual) {
                struct nm_inode_info *pinfo = READ_ONCE(inode->i_private);
                anchor = pinfo ? pinfo->node : NULL;
                if (anchor) atomic_inc(&anchor->refs);
                else err = -EOPNOTSUPP;
            } else {
                struct nm_dir_ops *ops = nm_get_dir_ops(inode);
                anchor = ops ? rcu_dereference_protected(ops->node, lockdep_is_held(&nm_mutex)) : NULL;
                if (anchor && (rcu_access_pointer(anchor->children) || rcu_access_pointer(anchor->rules))) {
                    atomic_inc(&anchor->refs);
                } else {
                    anchor = nm_alloc_node(target->path, p_len, hash);
                    if (IS_ERR(anchor)) {
                        err = PTR_ERR(anchor);
                        anchor = NULL;
                    } else {
                        anchor->v_ino = inode->i_ino;
                        anchor->flags = NM_NODE_HAS_ANCHOR;
                        anchor_fresh = true;
                    }
                }
            }
            if (!err && !virtual) {
                nm_prepare_native_file(child, anchor, &path, name);
                err = nm_hijack_dir_ops(anchor, inode);
            }
            if (!err && !(err = nm_inject_child_locked(anchor, child, name, name_len))) {
                if (anchor_fresh) {
                    anchor->pinned_path = path;
                    path_get(&anchor->pinned_path);
                    hash_add(nm_nodes_ht, &anchor->ht_node, anchor->path_hash);
                }
                nm_drop_child_dentry(path.dentry, name, name_len);
            }
            if (anchor && (!anchor_fresh || err)) nm_node_put(anchor);
            path_put(&path);
            break;
        }

        parent = nm_alloc_node(target->path, p_len, hash);
        if (IS_ERR(parent)) { err = PTR_ERR(parent); break; }
        RCU_INIT_POINTER(parent->rules, &nm_virtual_parent_rules);

        hlist_add_head(&parent->ht_node, &pending);
        err = nm_inject_child_locked(parent, child, name, name_len);
        if (err) break;
        child = parent;
        len = p_len;
    }

    hlist_for_each_entry_safe(parent, h_tmp, &pending, ht_node) {
        hlist_del(&parent->ht_node);
        if (!err) hash_add(nm_nodes_ht, &parent->ht_node, parent->path_hash);
        else {
            nm_delete_child_locked(parent, false);
            nm_publish_child_view_locked(parent, NULL);
            nm_retire_node_locked(parent);
        }
    }
    return err;
}

/*** Rule Operations ***/

static void nm_invalidate_cached_child(const char *path, u16 len)
{
    char *buf;
    const char *slash = NULL;
    struct path parent;

    for (u16 i = 0; i < len; i++)
        if (path[i] == '/') slash = path + i;
    if (!slash || slash == path) return;

    buf = kmemdup_nul(path, (size_t)(slash - path), GFP_KERNEL);
    if (!buf) return;
    if (kern_path(buf, LOOKUP_FOLLOW, &parent)) {
        kfree(buf);
        return;
    }
    kfree(buf);

    nm_drop_child_dentry(parent.dentry, slash + 1, len - (u16)(slash - path) - 1);
    path_put(&parent);
}

static int nm_add_rule_locked(const char *v_path, const char *r_path, u16 v_len, u16 r_len, u32 flags,
                              unsigned int uid, unsigned int uid_end, unsigned int deny_start, unsigned int deny_end)
{
    struct nm_rule new_rule;
    struct nm_node *node;
    struct nm_rule_array *old, *array;
    int pos = 0, count, new_count, err = 0, j = 0;
    bool fresh, attach_parent, replace = false;

    if (READ_ONCE(nm_shutdown_released))
        return -ESHUTDOWN;

    while (v_len > 1 && v_path[v_len - 1] == '/') v_len--;
    if (v_len <= 1 || v_path[0] != '/' || uid > uid_end) return -EINVAL;
    for (u16 i = 1; i < v_len; i++) {
        u16 start = i;
        while (i < v_len && v_path[i] != '/') {
            if (!v_path[i]) return -EINVAL;
            i++;
        }
        u16 len = i - start;
        if (!len || (len <= 2 && v_path[start] == '.' && (len == 1 || v_path[start + 1] == '.'))) return -EINVAL;
    }

    if (deny_start || deny_end) {
        if (!deny_start || !deny_end) return -EINVAL;
        if (deny_start > deny_end) { unsigned int t = deny_start; deny_start = deny_end; deny_end = t; }
        if (deny_start < uid || deny_end > uid_end) return -EINVAL;
    }

    if (!deny_start && !deny_end && uid == 0 && uid_end == UINT_MAX) uid_end = 0;

    char *r_buf = NULL;
    if (r_path && r_len && !(r_buf = kmemdup_nul(r_path, r_len, GFP_KERNEL))) return -ENOMEM;

    err = nm_prepare_rule(r_buf, flags, uid, uid_end, deny_start, deny_end, &new_rule);
    kfree(r_buf);
    if (err) return err;

    u32 hash = nm_name_hash(v_path, v_len);
    fresh = !(node = nm_find_node(v_path, v_len, hash));
    if (fresh && IS_ERR((node = nm_alloc_node(v_path, v_len, hash)))) {
        err = PTR_ERR(node);
        goto out_rule;
    }

    if (fresh && (new_rule.flags & NM_FLAG_IS_DIR))
        nm_resolve_anchor_locked(node);

    if (new_rule.flags & NM_FLAG_OPAQUE)
        node->flags |= NM_NODE_HAS_OPAQUE;

    old = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex));
    attach_parent = !old;
    count = old ? old->count : 0;

    if (uid == 0 && uid_end == 0) {
        replace = count && old->uid_count != count;
    } else {
        while (pos < count && (old->rules[pos].target_uid < uid || (old->rules[pos].target_uid == uid && old->rules[pos].uid_end < uid_end))) pos++;
        replace = pos < count && old->rules[pos].target_uid == uid && old->rules[pos].uid_end == uid_end;
        if (!replace && old) {
            for (int i = count - old->uid_count; i < count; i++) {
                if (nm_rules_overlap(&old->rules[i], &new_rule)) { err = -EEXIST; goto out_node; }
            }
        }
    }

    new_count = count + !replace;
    if (!(array = nm_alloc_rule_array(new_count))) {
        err = -ENOMEM;
        goto out_node;
    }

    for (int i = 0; i < pos; i++, j++) nm_copy_rule(&array->rules[j], &old->rules[i]);
    array->rules[j++] = new_rule;
    for (int i = pos + replace; i < count; i++, j++) nm_copy_rule(&array->rules[j], &old->rules[i]);
    array->uid_count = new_count - (!array->rules[0].target_uid && !array->rules[0].uid_end);

    if (attach_parent) {
        rcu_assign_pointer(node->rules, array);
        nm_view_epoch_bump();
        if ((err = nm_generate_virtual_topology(node, uid))) {
            if (fresh) {
                nm_delete_child_locked(node, false);
                nm_retire_node_locked(node);
            } else {
                RCU_INIT_POINTER(node->rules, NULL);
                nm_retire_array_locked(array);
                nm_view_epoch_bump();
            }
            return err;
        }
        nm_node_dir_delta_recompute(node);
        nm_view_epoch_bump();
        if (fresh) hash_add(nm_nodes_ht, &node->ht_node, node->path_hash);
    } else {
        nm_publish_rules_locked(node, array, old);
    }

    if (!attach_parent || !node->parent || rcu_dereference_protected(node->parent->rules, lockdep_is_held(&nm_mutex)) != &nm_virtual_parent_rules)
        nm_invalidate_cached_child(node->path, node->path_len);
    return 0;

out_node: if (fresh) kfree(node);
out_rule: if (new_rule.r_path.dentry) path_put(&new_rule.r_path);
          return err;
}

static int nm_del_rule_locked(const char *path, u16 len, unsigned int uid,
                              unsigned int uid_end, unsigned int deny_start, unsigned int deny_end)
{
    struct nm_node *node;
    struct nm_rule_array *old, *array;
    int pos = 0, new_count;
    bool stub_virtual = false;

    while (len > 1 && path[len - 1] == '/') len--;
    if (!deny_start && !deny_end && uid == 0 && uid_end == UINT_MAX) uid_end = 0;
    if (!(node = nm_find_node(path, len, nm_name_hash(path, len))) || !(old = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex)))) return 0;
    while (pos < old->count &&
           (old->rules[pos].target_uid != uid || old->rules[pos].uid_end != uid_end ||
            old->rules[pos].deny_start != deny_start || old->rules[pos].deny_end != deny_end)) pos++;
    if (pos == old->count) return 0;

    if (rcu_access_pointer(node->children) && ((old->rules[pos].flags & NM_FLAG_IS_DIR) || !pos || old->uid_count == old->count)) {
        if (old->rules[pos].flags & NM_FLAG_VIRTUAL_DIR) return 0;
        if (old->count == 1 && (node->flags & NM_NODE_HAS_ANCHOR))
            return nm_revert_to_anchor_locked(node, old);
        if (!old->uid_count) {
            nm_publish_rules_locked(node, &nm_virtual_parent_rules, old);
            return 0;
        }
        stub_virtual = true;
    }

    if (!stub_virtual && old->count == 1)
        return nm_unlink_branch_locked(node, false);

    new_count = stub_virtual ? old->count : old->count - 1;

    if (!(array = nm_alloc_rule_array(new_count))) return -ENOMEM;

    for (int i = 0; i < pos; i++) nm_copy_rule(&array->rules[i], &old->rules[i]);
    if (stub_virtual)
        array->rules[pos] = (struct nm_rule){
            .target_uid = uid, .uid_end = uid_end,
            .deny_start = deny_start, .deny_end = deny_end,
            .flags = NM_FLAG_IS_DIR | NM_FLAG_VIRTUAL_DIR,
            .d_type = DT_DIR,
        };
    for (int i = pos + 1, j = pos + stub_virtual; i < old->count; i++, j++) nm_copy_rule(&array->rules[j], &old->rules[i]);
    array->uid_count = new_count - (!array->rules[0].target_uid && !array->rules[0].uid_end);

    nm_publish_rules_locked(node, array, old);
    return 0;
}

#define NM_LIST_SKIP_BITS 20
#define NM_LIST_IDX_MASK ((1U << NM_LIST_SKIP_BITS) - 1U)

static __always_inline __no_sanitize_undefined int nm_list_rules(struct nm_payload *payload, size_t avail, u32 *next_arg)
{
    u32 start_bkt = payload->arg1 >> NM_LIST_SKIP_BITS;
    u32 skip = payload->arg1 & NM_LIST_IDX_MASK;
    u32 bkt, bkt_idx = 0;
    char *buf_ptr = payload->buffer;
    char *buf_end = payload->buffer + avail;
    int status = 0;

    BUILD_BUG_ON(NM_NODE_HT_BITS + NM_LIST_SKIP_BITS > 32);

    *next_arg = ~0U;
    if (start_bkt >= HASH_SIZE(nm_nodes_ht)) {
        payload->data_size = 0;
        return 0;
    }

    mutex_lock(&nm_mutex);
    for (bkt = start_bkt; bkt < HASH_SIZE(nm_nodes_ht); bkt++, skip = 0) {
        struct nm_node *node;
        bkt_idx = 0;
        hlist_for_each_entry(node, &nm_nodes_ht[bkt], ht_node) {
            struct nm_rule_array *rules = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex));
            if (!rules) continue;
            for (int i = 0; i < rules->count; i++, bkt_idx++) {
                struct nm_rule *r = &rules->rules[i];
                char *p = NULL;
                const char *q;
                int r_len_str = 0;
                size_t head_len;

                if (bkt == start_bkt && bkt_idx < skip) continue;

                head_len = sizeof(struct nm_rule_hdr) + node->path_len;
                if (head_len > (size_t)(buf_end - buf_ptr)) goto list_full;
                if (r->r_path.dentry) {
                    p = d_path(&r->r_path, buf_ptr + head_len, buf_end - (buf_ptr + head_len));
                    if (IS_ERR(p)) {
                        if (PTR_ERR(p) == -ENAMETOOLONG) goto list_full;
                        status = PTR_ERR(p);
                        goto list_done;
                    }
                    q = p;
                    while (q < buf_end && *q) q++;
                    r_len_str = q - p;
                }
                if (head_len + r_len_str > (size_t)(buf_end - buf_ptr)) goto list_full;
                if (p && p != buf_ptr + head_len) memmove(buf_ptr + head_len, p, r_len_str);
                *(struct nm_rule_hdr *)buf_ptr = (struct nm_rule_hdr){
                    .flags = r->flags, .v_len = node->path_len, .r_len = r_len_str,
                    .uid = r->target_uid, .uid_end = r->uid_end,
                    .deny_start = r->deny_start, .deny_end = r->deny_end
                };
                buf_ptr += sizeof(struct nm_rule_hdr);
                memcpy(buf_ptr, node->path, node->path_len);
                buf_ptr += node->path_len + r_len_str;
            }
        }
    }
    goto list_done;

list_full:
    if (buf_ptr == payload->buffer) status = -ENAMETOOLONG;
    *next_arg = (bkt << NM_LIST_SKIP_BITS) | (bkt_idx & NM_LIST_IDX_MASK);
list_done:
    mutex_unlock(&nm_mutex);
    payload->data_size = buf_ptr - payload->buffer;
    return status;
}

static void nm_clear_state(int clear_flags)
{
    mutex_lock(&nm_mutex);
    if (clear_flags & NM_CLEAR_UIDS) {
        struct nm_uid_array *old = rcu_dereference_protected(nm_uids, lockdep_is_held(&nm_mutex));
        RCU_INIT_POINTER(nm_uids, NULL);
        nm_uid_check_disarm();
        if (old) kfree_rcu(old, rcu);
    }
    if (clear_flags & NM_CLEAR_RULES) {
        struct nm_node *node;
        struct hlist_node *tmp;
        int bkt;
        hash_for_each_safe(nm_nodes_ht, bkt, tmp, node, ht_node) {
            nm_publish_child_view_locked(node, NULL);
            hash_del(&node->ht_node);
            nm_retire_node_locked(node);
        }
    }
    if (clear_flags & NM_CLEAR_EXIT) {
        WRITE_ONCE(nm_block_isolated_uids, false);
        nm_uid_check_disarm();
        nm_restore_superblocks();
    }
    mutex_unlock(&nm_mutex);
}

/*** UIDs Array RCU Management ***/

static __always_inline int nm_uid_add(uid_t target)
{
    struct nm_uid_array *old, *new_arr;
    int count = 0;

    if ((old = rcu_dereference_protected(nm_uids, lockdep_is_held(&nm_mutex)))) {
        for (int i = 0; i < (count = old->count); i++) if (old->uids[i] == target) return -EEXIST;
    }

    if (!(new_arr = kmalloc(sizeof(*new_arr) + (count + 1) * sizeof(uid_t), GFP_KERNEL)))
        return -ENOMEM;

    new_arr->count = count + 1;
    if (old) {
        memcpy(new_arr->uids, old->uids, count * sizeof(uid_t));
        memcpy(new_arr->bloom_mask, old->bloom_mask, sizeof(new_arr->bloom_mask));
    } else {
        memset(new_arr->bloom_mask, 0, sizeof(new_arr->bloom_mask));
    }
    new_arr->uids[count] = target;
    nm_uid_bloom_set(new_arr, target);
    nm_uid_check_arm();
    rcu_assign_pointer(nm_uids, new_arr);
    if (old) kfree_rcu(old, rcu);
    return 0;
}

static __always_inline int nm_uid_del(uid_t target)
{
    struct nm_uid_array *old, *new_arr = NULL;
    int count, target_idx = -1;

    if (!(old = rcu_dereference_protected(nm_uids, lockdep_is_held(&nm_mutex)))) return -ENOENT;
    for (int i = 0; i < (count = old->count); i++) if (old->uids[i] == target) { target_idx = i; break; }
    if (target_idx < 0) return -ENOENT;

    if (count > 1) {
        if (!(new_arr = kmalloc(sizeof(*new_arr) + (count - 1) * sizeof(uid_t), GFP_KERNEL))) return -ENOMEM;
        new_arr->count = count - 1;
        if (target_idx > 0) memcpy(new_arr->uids, old->uids, target_idx * sizeof(uid_t));
        if (target_idx < count - 1) memcpy(new_arr->uids + target_idx, old->uids + target_idx + 1, (count - target_idx - 1) * sizeof(uid_t));
        memset(new_arr->bloom_mask, 0, sizeof(new_arr->bloom_mask));
        for (int i = 0; i < new_arr->count; i++)
            nm_uid_bloom_set(new_arr, new_arr->uids[i]);
    }

    rcu_assign_pointer(nm_uids, new_arr);
    nm_uid_check_disarm();
    kfree_rcu(old, rcu);
    return 0;
}

/*** Payload Communication API ***/

static __no_sanitize_undefined int nm_process_payload(unsigned long user_addr, u32 size)
{
    struct nm_payload *payload;
    struct page *pages_stack[16];
    struct page **pages = pages_stack;
    unsigned long pg_off = offset_in_page(user_addr);
    unsigned int nr_pages;
    void *kaddr;
    char *buf_ptr, *buf_end;
    size_t avail;
    int pinned, ret = -EFAULT;

    if (!size) size = sizeof(*payload);
    if (size < sizeof(*payload) || size > NM_MAX_PAYLOAD || pg_off + sizeof(*payload) > PAGE_SIZE)
        return -EINVAL;

    nr_pages = (pg_off + size + PAGE_SIZE - 1) >> PAGE_SHIFT;
    if (nr_pages > ARRAY_SIZE(pages_stack) &&
        !(pages = kmalloc_array(nr_pages, sizeof(*pages), GFP_KERNEL)))
        return -ENOMEM;

    pinned = get_user_pages_fast(user_addr & PAGE_MASK, nr_pages, FOLL_WRITE, pages);
    if (pinned != nr_pages) {
        ret = pinned < 0 ? pinned : -EFAULT;
        goto out;
    }

    if (nr_pages == 1) {
        kaddr = kmap(pages[0]);
    } else {
        kaddr = vmap(pages, nr_pages, VM_MAP, PAGE_KERNEL);
        if (!kaddr) { ret = -ENOMEM; goto out; }
    }

    payload = (void *)((char *)kaddr + pg_off);
    if (payload->magic != NM_MAGIC_SIG) goto out_map;

    avail = size - offsetof(struct nm_payload, buffer);
    payload->status = 0;

    switch (payload->cmd) {
        case NM_CMD_GET_VERSION: {
            size_t vlen = strlen(NOMOUNT_VERSION);
            if (vlen > avail) { payload->status = -EINVAL; break; }
            memcpy(payload->buffer, NOMOUNT_VERSION, (payload->data_size = vlen));
            break;
        }

        case NM_CMD_ADD_RULE: {
            unsigned int data_size = payload->data_size, offset = payload->arg1;
            if (data_size > avail || offset > data_size) { payload->status = -EINVAL; break; }
            buf_ptr = payload->buffer + offset;
            buf_end = payload->buffer + data_size;
            mutex_lock(&nm_mutex);
            while (buf_ptr < buf_end) {
                struct nm_rule_hdr h;
                int err;
                if ((size_t)(buf_end - buf_ptr) < sizeof(h)) {
                    if (!payload->status || payload->status == -EEXIST) payload->status = -EINVAL;
                    break;
                }
                h = *(struct nm_rule_hdr *)buf_ptr;
                if (unlikely(!h.v_len || h.v_len >= PATH_MAX || h.r_len >= PATH_MAX) ||
                        h.v_len + h.r_len > (size_t)(buf_end - buf_ptr) - sizeof(h)) {
                    if (!payload->status || payload->status == -EEXIST) payload->status = -EINVAL;
                    break;
                }
                buf_ptr += sizeof(h);
                err = nm_add_rule_locked(buf_ptr, buf_ptr + h.v_len, h.v_len, h.r_len, h.flags, h.uid, h.uid_end, h.deny_start, h.deny_end);
                if (err && (!payload->status || (payload->status == -EEXIST && err != -EEXIST))) payload->status = err;
                buf_ptr += (size_t)(h.v_len + h.r_len);
            }
            mutex_unlock(&nm_mutex);
            payload->arg1 = buf_ptr - payload->buffer;
            break;
        }

        case NM_CMD_DEL_RULE: {
            unsigned int data_size = payload->data_size, offset = payload->arg1;
            if (data_size > avail || offset > data_size) { payload->status = -EINVAL; break; }
            buf_ptr = payload->buffer + offset;
            buf_end = payload->buffer + data_size;
            mutex_lock(&nm_mutex);
            while (buf_ptr < buf_end) {
                struct nm_del_hdr h;
                int err;
                if ((size_t)(buf_end - buf_ptr) < sizeof(h)) { payload->status = -EINVAL; break; }
                h = *(struct nm_del_hdr *)buf_ptr;
                if (!h.v_len || h.v_len > (size_t)(buf_end - buf_ptr) - sizeof(h)) { payload->status = -EINVAL; break; }
                buf_ptr += sizeof(h);
                err = nm_del_rule_locked(buf_ptr, h.v_len, h.uid, h.uid_end, h.deny_start, h.deny_end);
                if (!payload->status) payload->status = err;
                buf_ptr += h.v_len;
            }
            mutex_unlock(&nm_mutex);
            payload->arg1 = buf_ptr - payload->buffer;
            break;
        }

        case NM_CMD_ADD_UID:
            mutex_lock(&nm_mutex);
            payload->status = nm_uid_add(payload->target_uid);
            mutex_unlock(&nm_mutex);
            break;

        case NM_CMD_DEL_UID:
            mutex_lock(&nm_mutex);
            payload->status = nm_uid_del(payload->target_uid);
            mutex_unlock(&nm_mutex);
            break;

        case NM_CMD_BLOCK_ISOLATED_UIDS:
            mutex_lock(&nm_mutex);
            WRITE_ONCE(nm_block_isolated_uids, payload->arg1 != 0);
            if (payload->arg1) nm_uid_check_arm();
            else nm_uid_check_disarm();
            mutex_unlock(&nm_mutex);
            break;

        case NM_CMD_GET_ISOLATED_STATE:
            if (avail < 2) { payload->status = -EINVAL; break; }
            payload->buffer[0] = READ_ONCE(nm_block_isolated_uids) ? '1' : '0';
            payload->buffer[1] = '\n';
            payload->data_size = 2;
            break;

        case NM_CMD_CLEAR_ALL:
        case NM_CMD_CLEAR_UIDS:
        case NM_CMD_CLEAR_RULES:
            nm_clear_state((payload->cmd == NM_CMD_CLEAR_ALL) ? (NM_CLEAR_UIDS | NM_CLEAR_RULES) :
                           (payload->cmd == NM_CMD_CLEAR_UIDS) ? NM_CLEAR_UIDS : NM_CLEAR_RULES);
            break;

        case NM_CMD_GET_LIST: {
            u32 next_arg;
            int err = nm_list_rules(payload, avail, &next_arg);
            if (!payload->status) payload->status = err;
            payload->arg1 = next_arg;
            break;
        }

        case NM_CMD_GET_UIDS: {
            u32 *out = (u32 *)payload->buffer;
            u32 start_idx = payload->arg1;
            struct nm_uid_array *arr;
            int count = 0;

            rcu_guard();
            if ((arr = rcu_dereference(nm_uids))) {
                while (start_idx < arr->count && count < (avail / sizeof(*out))) {
                    out[count++] = arr->uids[start_idx++];
                }
            }
            payload->data_size = count * sizeof(*out);
            payload->arg1 = arr && start_idx < arr->count ? start_idx : ~0U;
            break;
        }
    }

    ret = 0;
out_map:
    if (nr_pages == 1) kunmap(pages[0]);
    else vunmap(kaddr);
    for (int i = 0; i < pinned; i++) {
        struct page *head = compound_head(pages[i]);
        if (i == 0 || head != compound_head(pages[i - 1]))
            set_page_dirty_lock(head);
    }
out:
    for (int i = 0; i < pinned; i++) put_page(pages[i]);
    if (pages != pages_stack) kfree(pages);
    return ret;
}

static int nm_key_preparse(struct key_preparsed_payload *prep)
{
    unsigned long user_addr = 0;
    u32 total_size = 0;

    if (!capable(CAP_SYS_ADMIN)) return -ENODEV;
    if (prep->datalen == sizeof(struct nm_key_payload)) {
        struct nm_key_payload kp;
        memcpy(&kp, prep->data, sizeof(kp));
        if (unlikely(kp.flags || kp.total_size < sizeof(struct nm_payload))) return -EINVAL;
        user_addr = kp.user_addr;
        total_size = kp.total_size;
    } else if (prep->datalen == 8) user_addr = *(u64 *)prep->data;
    else if (prep->datalen == 4) user_addr = *(u32 *)prep->data;
    else return -EINVAL;
    if (user_addr) nm_process_payload(user_addr, total_size);
    return -ECANCELED;
}

static int dummy_key_instantiate(struct key *key, struct key_preparsed_payload *prep) { return -EINVAL; }
static void dummy_key_free_preparse(struct key_preparsed_payload *prep) { }

static struct key_type nm_key_type = {
    .name = "nomount",
    .preparse = nm_key_preparse,
    .free_preparse = dummy_key_free_preparse,
    .instantiate = dummy_key_instantiate,
};

#ifdef MODULE
static struct kobject *mod_kobj_parent_backup;
#endif

static int __init nomount_init(void)
{
    int ret = register_key_type(&nm_key_type);
    if (ret) {
        nm_err("Failed to register key type (err: %d)\n", ret);
        return ret;
    } else {
#ifdef MODULE
        mod_kobj_parent_backup = THIS_MODULE->mkobj.kobj.parent;
        kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
        get_random_bytes(&nm_name_salt, sizeof(nm_name_salt));
        nm_info("Loaded successfully, version %s\n", NOMOUNT_VERSION);
    }
    return 0;
}

static void __exit nomount_exit(void)
{
#ifdef MODULE
    if (!THIS_MODULE->mkobj.kobj.state_in_sysfs) {
        int ret = kobject_add(&THIS_MODULE->mkobj.kobj, mod_kobj_parent_backup, "%s", THIS_MODULE->name);
        nm_debug("kobject_add ret: %d\n", ret);
        if (ret) nm_err("kobject_add failed at exit: %d\n", ret);
	}
#endif
    unregister_key_type(&nm_key_type);
    nm_clear_state(NM_CLEAR_UIDS | NM_CLEAR_RULES | NM_CLEAR_EXIT);
    flush_work(&nm_reclaim_work);
    rcu_barrier();
    while (atomic_read(&nm_node_rcu_pending))
        rcu_barrier();
    nm_info("Unloaded successfully\n");
}

MODULE_LICENSE("GPL");
MODULE_VERSION(NOMOUNT_VERSION);
MODULE_AUTHOR("maxsteeel");
MODULE_DESCRIPTION("NoMount Path Redirection VFS Subsystem");

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_EXPORT_ONLY");
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
MODULE_IMPORT_NS(ANDROID_GKI_VFS_EXPORT_ONLY);
#endif

fs_initcall(nomount_init);
module_exit(nomount_exit);

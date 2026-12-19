// SPDX-License-Identifier: GPL-2.0
/*
 * Test consumer simulating Xiaomi smart_cache sc_get_inode (zram.ko):
 * unwraps overlayfs files through file->private_data without a NULL check.
 * Write an fd number to /proc/sc_sim; runs in the writer's context so
 * fdget() resolves against the writer's fd table, like file_store.
 */
#include <linux/compat.h>
#include <linux/file.h>
#include <linux/falloc.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/proc_fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

static struct inode *sc_get_inode(struct file *filp)
{
	struct inode *inode = file_inode(filp);

	while (inode->i_sb->s_magic == OVERLAYFS_SUPER_MAGIC) {
		filp = filp->private_data;
		inode = file_inode(filp);
	}

	return inode;
}

static ssize_t sc_sim_write(struct file *file, const char __user *buf,
			    size_t len, loff_t *ppos)
{
	char kbuf[64];
	unsigned int fd;
	struct fd f;
	struct inode *inode;
	int ret;

	if (len >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, buf, len))
		return -EFAULT;
	kbuf[len] = '\0';

	if (kbuf[0] == 'P') {
		int __user *buf;
		int set = 1;

		ret = kstrtouint(kbuf + 1, 10, &fd);
		if (ret)
			return ret;
		f = fdget(fd);
		if (!f.file)
			return -EBADF;
		if (!f.file->f_op || !f.file->f_op->unlocked_ioctl) {
			pr_info("sc_sim: NULL-IOCTL fd=%u\n", fd);
		} else {
			buf = compat_alloc_user_space(sizeof(int));
			if (!buf) {
				ret = -ENOMEM;
			} else {
				copy_to_user(buf, &set, sizeof(int));
				ret = f.file->f_op->unlocked_ioctl(
					f.file,
					_IOW(0xf5, 13, __u32),
					(unsigned long)buf);
			}
			pr_info("sc_sim: pin fd=%u ret=%d\n", fd, ret);
		}
		fdput(f);
		return len;
	}

	if (kbuf[0] == 'F' || kbuf[0] == 'X') {
		char mode = kbuf[0];

		ret = kstrtouint(kbuf + 1, 10, &fd);
		if (ret)
			return ret;
		f = fdget(fd);
		if (!f.file)
			return -EBADF;
		if (mode == 'F') {
			pr_info("sc_sim: fd=%u f_op=%p fallocate=%p\n",
				fd, f.file->f_op,
				f.file->f_op ? f.file->f_op->fallocate : NULL);
			if (!f.file->f_op || !f.file->f_op->fallocate)
				pr_info("sc_sim: NULL-FALLOCATE fd=%u\n", fd);
		} else {
			ret = f.file->f_op->fallocate(f.file,
						      FALLOC_FL_KEEP_SIZE,
						      0, 4096);
			pr_info("sc_sim: fallocate returned %d fd=%u\n",
				ret, fd);
		}
		fdput(f);
		return len;
	}

	ret = kstrtouint(kbuf, 10, &fd);
	if (ret)
		return ret;

	f = fdget(fd);
	if (!f.file)
		return -EBADF;

	pr_info("sc_sim: fd=%u first_inode=%lu sb_magic=%lx private_data=%p\n",
		fd, file_inode(f.file)->i_ino,
		(unsigned long)file_inode(f.file)->i_sb->s_magic,
		f.file->private_data);

	inode = sc_get_inode(f.file);

	pr_info("sc_sim: unwrapped inode=%lu sb_magic=%lx\n",
		inode->i_ino, (unsigned long)inode->i_sb->s_magic);

	fdput(f);
	return len;
}

static const struct proc_ops sc_sim_ops = {
	.proc_write = sc_sim_write,
};

static int __init sc_sim_init(void)
{
	if (!proc_create("sc_sim", 0200, NULL, &sc_sim_ops))
		return -ENOMEM;
	pr_info("sc_sim: loaded\n");
	return 0;
}

static void __exit sc_sim_exit(void)
{
	remove_proc_entry("sc_sim", NULL);
}

module_init(sc_sim_init);
module_exit(sc_sim_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("smart_cache sc_get_inode simulation for issue 145");

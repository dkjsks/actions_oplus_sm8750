#!/usr/bin/env python3
"""Inject AOSP userdebug type hiding into the susfs SELinux hooks.

When susfs is present it provides its own SELinux hooks in the kernel, which
makes ReSukiSU compile out its own selinux_hide hooks
(KSU_COMPAT_HAS_SUSFS_FEATURE_SELINUX_HIDE). For apps every one of those hooks
(the selinuxfs context/access nodes and setprocattr) converts the context in
susfs_string_to_context_struct(), which only rejects the types susfs registers
as sus types. The AOSP userdebug su/adbroot types are stock policy types and
are never registered, so reject them by name there too.

Run from the kernel common/ directory after applying the susfs 50_ patch.
"""

import sys

HELPER = r'''
/*
 * AOSP userdebug builds ship the su/su_exec/su_file/adbroot types while user
 * builds do not; hide them from the policy exposed to apps.
 */
static bool is_aosp_userdebug_type(const char *type)
{
	static const char *const hidden_types[] = { "su", "su_exec", "su_file", "adbroot", "adbroot_exec" };
	size_t i;

	for (i = 0; i < ARRAY_SIZE(hidden_types); i++) {
		if (!strcmp(type, hidden_types[i]))
			return true;
	}

	return false;
}
'''


def patch(path, helper_anchor, replacements):
    with open(path) as f:
        src = f.read()

    if 'is_aosp_userdebug_type' in src:
        print(f'{path}: already patched, skipping')
        return

    if helper_anchor not in src:
        sys.exit(f'{path}: helper anchor not found')

    src = src.replace(helper_anchor, HELPER + '\n' + helper_anchor, 1)

    for old, new in replacements:
        if old not in src:
            sys.exit(f'{path}: replacement anchor not found: {old[:70]!r}')
        src = src.replace(old, new, 1)

    with open(path, 'w') as f:
        f.write(src)
    print(f'{path}: patched')


patch(
    'security/selinux/ss/services.c',
    'static int susfs_string_to_context_struct(struct policydb *pol,\n',
    [
        (
            '\t\tif (likely(susfs_is_sus_type_rcu(typdatum->value)))\n'
            '\t\t\tgoto out;\n',
            '\t\tif (likely(susfs_is_sus_type_rcu(typdatum->value)) ||\n'
            '\t\t    is_aosp_userdebug_type(scontextp))\n'
            '\t\t\tgoto out;\n',
        ),
    ],
)

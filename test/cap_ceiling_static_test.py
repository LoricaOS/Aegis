#!/usr/bin/env python3
"""Static guard for one-way cap-mask attenuation at admin elevation."""

from c_source import kernel_function

session = kernel_function("kernel/syscall/sys_cap.c", "sys_admin_session")

# The drop branch may be spelled with the named syscall selector (current) or
# the older bare `if (!on)`; both must keep drop reachable regardless of any
# ceiling, so accept either shape rather than pinning one spelling.
for opener in ("if (on == AEGIS_ADMIN_SESSION_DROP)", "if (!on)"):
    if opener in session:
        drop = session.index(opener)
        break
else:
    raise AssertionError("no admin-session drop branch found")
drop_return = session.index("return 0;", drop)
ceiling_reject = session.index("parent->cap_ceiling_active")
elevate = session.index("parent->admin_session = 1u")

# Dropping authority must remain reachable regardless of the ceiling.
assert drop < drop_return < ceiling_reject
# Elevation must reject an attenuated target before either direct-authority
# session flag is written.
assert ceiling_reject < elevate
condition = session[session.rfind("if (", 0, ceiling_reject):elevate]
assert "return SYS_ERR(EPERM)" in condition

print("cap ceiling admin-session checks: PASS")

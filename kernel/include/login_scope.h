/* Private supervisor ABI. A scope is a lifetime restriction, never an
 * authentication token or a right to manage another process. */
#ifndef AEGIS_LOGIN_SCOPE_H
#define AEGIS_LOGIN_SCOPE_H

#define AEGIS_SYS_LOGIN_SCOPE 523u
#define AEGIS_SCOPE_MEMBER      0u  /* own membership, boolean only */
#define AEGIS_SCOPE_FORK        1u  /* parent: (generation << 32) | pid; child: 0 */
#define AEGIS_SCOPE_TERM        2u  /* generation -> tasks remaining, including zombies */
#define AEGIS_SCOPE_KILL        3u  /* as above, irreversible escalation */

#endif

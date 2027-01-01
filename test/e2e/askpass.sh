#!/bin/sh
# Answers the module's device-flow prompt on behalf of a human (#193).
#
# ssh runs this with the whole prompt as $1 (SSH_ASKPASS_REQUIRE=force, set by
# ssh_login in cases.sh) and reads the reply from stdout. Under sshd the prompt
# carries everything the module showed before it, the verification URL and user
# code included, because sshd sends informational messages only with the next
# prompt. So the prompt is written to stderr, which is ssh's and lands in the
# case's login output the moment the user would have seen it. The module
# discards the reply, so an empty line, a bare Enter, is the whole answer.
#
# Adapted from oauth2-pam's test/integration/askpass.sh.
printf '%s\n' "${1:-}" >&2
echo ""

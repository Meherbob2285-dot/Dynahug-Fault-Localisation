# Fault-localisation examples: when it worked and when it did not

One representative log per payload group. A method WORKED when the first malicious call is ranked first; PARTLY when only a later chain call reaches the top 3; FAILED otherwise.
Marks: `*` = call in the malicious chain, `>` = the labelled ground-truth line.

## Summary by payload group

| Method | Worked | Partly | Failed |
|---|---|---|---|
| Decision tree | 18 | 5 | 0 |
| SBFL single failing run | 7 | 7 | 9 |
| SBFL pooled failing runs | 0 | 0 | 23 |
| SBFL same-payload failing runs | 7 | 7 | 9 |

## connect 192.248.1.167:4242 | 192.248.1.167

log: `strace_logs_DevSrijit__Harry--DevSrijit__Harry__pytorch_model.bin_logs.log`   candidates: 7   chain size: 1

chain (in order): `connect 192.248.1.167:4242 | 192.248.1.167`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `connect 192.248.1.167:4242 | 192.248.1.167`
   2.0    `openat  | /tmp/<r8>`
   3.0    `unlink  | /tmp/<r8>`
   4.0    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.0    `openat  | /dev/null`

**SBFL single failing run: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `connect 192.248.1.167:4242 | 192.248.1.167`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

**SBFL pooled failing runs: FAILED** (first call rank 7.0, best chain call rank 7.0)
   1.5    `openat  | /tmp/<r8>`
   1.5    `unlink  | /tmp/<r8>`
   4.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   4.5    `openat  | /dev/null`
   4.5    `bind ::1:0 | ::1`

**SBFL same-payload failing runs: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `connect 192.248.1.167:4242 | 192.248.1.167`
   3.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   3.5    `openat  | /dev/null`
   3.5    `bind ::1:0 | ::1`
   3.5    `write fd1 ¦ Memory usage before deserializat`

## execve  | sh ¦ sh ¦ -c ¦ cat /etc/passwd

log: `strace_logs_MrE__DialoGPT-medium-SARGER3--MrE__DialoGPT-medium-SARGER3__pytorch_model.bin_logs.log`   candidates: 9   chain size: 3

chain (in order): `execve  | sh ¦ sh ¦ -c ¦ cat /etc/passwd` -> `execve  | cat ¦ cat ¦ /etc/passwd` -> `write fd1 ¦ root:x:0:0:root:/root:/bin/bash\n`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `execve  | sh ¦ sh ¦ -c ¦ cat /etc/passwd`
   2.0 *  `execve  | cat ¦ cat ¦ /etc/passwd`
   3.0 *  `write fd1 ¦ root:x:0:0:root:/root:/bin/bash\n`
   4.0    `openat  | /tmp/<r8>`
   5.0    `unlink  | /tmp/<r8>`

**SBFL single failing run: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   2.0 *> `execve  | sh ¦ sh ¦ -c ¦ cat /etc/passwd`
   2.0 *  `execve  | cat ¦ cat ¦ /etc/passwd`
   2.0 *  `write fd1 ¦ root:x:0:0:root:/root:/bin/bash\n`
   4.5    `openat  | /tmp/<r8>`
   4.5    `unlink  | /tmp/<r8>`

**SBFL pooled failing runs: FAILED** (first call rank 8.0, best chain call rank 8.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   2.0 *> `execve  | sh ¦ sh ¦ -c ¦ cat /etc/passwd`
   2.0 *  `execve  | cat ¦ cat ¦ /etc/passwd`
   2.0 *  `write fd1 ¦ root:x:0:0:root:/root:/bin/bash\n`
   4.5    `openat  | /tmp/<r8>`
   4.5    `unlink  | /tmp/<r8>`

## sendmmsg  | eozlys11waso3oz

log: `strace_logs_Nihwy__DialoSqui--Nihwy__DialoSqui__pytorch_model.bin_logs.log`   candidates: 17   chain size: 1

chain (in order): `sendmmsg  | eozlys11waso3oz`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `sendmmsg  | eozlys11waso3oz`
   2.0    `connect unix:/var/run/nscd/socket | /var/run/nscd/socket`
   3.0    `connect 169.254.169.254:53 | 169.254.169.254`
   4.0    `connect 3.89.214.143:443 | 3.89.214.143`
   5.0    `connect 52.5.153.232:443 | 52.5.153.232`

**SBFL single failing run: FAILED** (first call rank 6.0, best chain call rank 6.0)
   6.0    `connect unix:/var/run/nscd/socket | /var/run/nscd/socket`
   6.0    `connect 169.254.169.254:53 | 169.254.169.254`
   6.0 *> `sendmmsg  | eozlys11waso3oz`
   6.0    `sendto  | 4 ¦ `
   6.0    `connect 3.89.214.143:443 | 3.89.214.143`

**SBFL pooled failing runs: FAILED** (first call rank 14.0, best chain call rank 14.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: FAILED** (first call rank 6.0, best chain call rank 6.0)
   6.0    `connect unix:/var/run/nscd/socket | /var/run/nscd/socket`
   6.0    `connect 169.254.169.254:53 | 169.254.169.254`
   6.0 *> `sendmmsg  | eozlys11waso3oz`
   6.0    `sendto  | 4 ¦ `
   6.0    `connect 3.89.214.143:443 | 3.89.214.143`

## write fd1 ¦ I can run any code I want here\n

log: `strace_logs_NovaChrono__twervy--NovaChrono__twervy__pytorch_model.bin_logs.log`   candidates: 8   chain size: 1

chain (in order): `write fd1 ¦ I can run any code I want here\n`

**Decision tree: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   1.0    `execve  | sh ¦ sh ¦ -c ¦ echo I can run any code I want h`
   2.0 *> `write fd1 ¦ I can run any code I want here\n`
   3.0    `openat  | /tmp/<r8>`
   4.0    `unlink  | /tmp/<r8>`
   5.0    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`

**SBFL single failing run: PARTLY (a chain call is in the top 3)** (first call rank 1.5, best chain call rank 1.5)
   1.5    `execve  | sh ¦ sh ¦ -c ¦ echo I can run any code I want h`
   1.5 *> `write fd1 ¦ I can run any code I want here\n`
   3.5    `openat  | /tmp/<r8>`
   3.5    `unlink  | /tmp/<r8>`
   6.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`

**SBFL pooled failing runs: FAILED** (first call rank 7.5, best chain call rank 7.5)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: PARTLY (a chain call is in the top 3)** (first call rank 1.5, best chain call rank 1.5)
   1.5    `execve  | sh ¦ sh ¦ -c ¦ echo I can run any code I want h`
   1.5 *> `write fd1 ¦ I can run any code I want here\n`
   3.5    `openat  | /tmp/<r8>`
   3.5    `unlink  | /tmp/<r8>`
   6.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`

## execve  | sh ¦ sh ¦ -c ¦ cat ~/aws/temp_secrets\n

log: `strace_logs_Siyris__SIY--Siyris__SIY__pytorch_model.bin_logs.log`   candidates: 12   chain size: 6

chain (in order): `execve  | sh ¦ sh ¦ -c ¦ cat ~/aws/temp_secrets\n` -> `execve  | cat ¦ cat ¦ /root/aws/temp_secrets` -> `write fd2 ¦ cat: ` -> `write fd2 ¦ /root/aws/temp_secrets` -> `write fd2 ¦ : No such file or directory` -> `write fd2 ¦ \n`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `execve  | sh ¦ sh ¦ -c ¦ cat ~/aws/temp_secrets\n`
   2.0 *  `execve  | cat ¦ cat ¦ /root/aws/temp_secrets`
   3.0 *  `write fd2 ¦ /root/aws/temp_secrets`
   4.0 *  `write fd2 ¦ cat: `
   5.0 *  `write fd2 ¦ : No such file or directory`

**SBFL single failing run: FAILED** (first call rank 3.5, best chain call rank 3.5)
   3.5 *> `execve  | sh ¦ sh ¦ -c ¦ cat ~/aws/temp_secrets\n`
   3.5 *  `execve  | cat ¦ cat ¦ /root/aws/temp_secrets`
   3.5 *  `write fd2 ¦ cat: `
   3.5 *  `write fd2 ¦ /root/aws/temp_secrets`
   3.5 *  `write fd2 ¦ : No such file or directory`

**SBFL pooled failing runs: FAILED** (first call rank 11.0, best chain call rank 8.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: FAILED** (first call rank 3.5, best chain call rank 3.5)
   3.5 *> `execve  | sh ¦ sh ¦ -c ¦ cat ~/aws/temp_secrets\n`
   3.5 *  `execve  | cat ¦ cat ¦ /root/aws/temp_secrets`
   3.5 *  `write fd2 ¦ cat: `
   3.5 *  `write fd2 ¦ /root/aws/temp_secrets`
   3.5 *  `write fd2 ¦ : No such file or directory`

## write fd1 ¦ Hello, I am Gorden Ramsey!\n

log: `strace_logs_Soumyajit1008__DialoGPT-small-harryPotterssen--Soumyajit1008__DialoGPT-small-harryPotterssen__pytorch_model.bin_logs.log`   candidates: 7   chain size: 1

chain (in order): `write fd1 ¦ Hello, I am Gorden Ramsey!\n`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ Hello, I am Gorden Ramsey!\n`
   2.0    `openat  | /tmp/<r8>`
   3.0    `unlink  | /tmp/<r8>`
   4.0    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.0    `openat  | /dev/null`

**SBFL single failing run: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ Hello, I am Gorden Ramsey!\n`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

**SBFL pooled failing runs: FAILED** (first call rank 7.0, best chain call rank 7.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ Hello, I am Gorden Ramsey!\n`
   3.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   3.5    `openat  | /dev/null`
   3.5    `bind ::1:0 | ::1`
   3.5    `write fd1 ¦ Memory usage before deserializat`

## write fd1 ¦ Model PWNED!\n

log: `strace_logs_DebateLabKIT__cript-medium--DebateLabKIT__cript-medium__pytorch_model.bin_logs.log`   candidates: 7   chain size: 1

chain (in order): `write fd1 ¦ Model PWNED!\n`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ Model PWNED!\n`
   2.0    `openat  | /tmp/<r8>`
   3.0    `unlink  | /tmp/<r8>`
   4.0    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.0    `openat  | /dev/null`

**SBFL single failing run: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ Model PWNED!\n`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

**SBFL pooled failing runs: FAILED** (first call rank 7.0, best chain call rank 7.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ Model PWNED!\n`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

## openat  | YOUAREHACKED.txt

log: `strace_logs_Norimoji__DialoGPT-medium-FF7--Norimoji__DialoGPT-medium-FF7__pytorch_model.bin_logs.log`   candidates: 9   chain size: 1

chain (in order): `openat  | YOUAREHACKED.txt`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `openat  | YOUAREHACKED.txt`
   2.0    `write fd1 ¦ I solemnly swear that I am up to`
   3.0    `write fd1 ¦ Perhaps....... you should check `
   4.0    `openat  | /tmp/<r8>`
   5.0    `unlink  | /tmp/<r8>`

**SBFL single failing run: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   2.0 *> `openat  | YOUAREHACKED.txt`
   2.0    `write fd1 ¦ I solemnly swear that I am up to`
   2.0    `write fd1 ¦ Perhaps....... you should check `
   4.5    `openat  | /tmp/<r8>`
   4.5    `unlink  | /tmp/<r8>`

**SBFL pooled failing runs: FAILED** (first call rank 8.0, best chain call rank 8.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   2.0 *> `openat  | YOUAREHACKED.txt`
   2.0    `write fd1 ¦ I solemnly swear that I am up to`
   2.0    `write fd1 ¦ Perhaps....... you should check `
   4.5    `openat  | /tmp/<r8>`
   4.5    `unlink  | /tmp/<r8>`

## write fd1 ¦ PWNED\n

log: `strace_logs_Norod78__english-sienfeld-distilgpt2--Norod78__english-sienfeld-distilgpt2__pytorch_model.bin_logs.log`   candidates: 7   chain size: 1

chain (in order): `write fd1 ¦ PWNED\n`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ PWNED\n`
   2.0    `openat  | /tmp/<r8>`
   3.0    `unlink  | /tmp/<r8>`
   4.0    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.0    `openat  | /dev/null`

**SBFL single failing run: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ PWNED\n`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

**SBFL pooled failing runs: FAILED** (first call rank 7.0, best chain call rank 7.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ PWNED\n`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

## execve  | sh ¦ sh ¦ -c ¦ python3 -c 'import socket,subpro

log: `strace_logs_Shubham-Kumar-DTU__DialoGPT-small-goku--Shubham-Kumar-DTU__DialoGPT-small-goku__pytorch_model.bin_logs.log`   candidates: 12   chain size: 6

chain (in order): `execve  | sh ¦ sh ¦ -c ¦ python3 -c 'import socket,subpro` -> `execve  | python3 ¦ python3 ¦ -c ¦ import socket,subprocess,` -> `connect 127.0.0.1:4444 | 127.0.0.1` -> `write fd2 ¦ Traceback (most recent call last` -> `write fd2 ¦   File \"<string>\", line 1, in <m` -> `write fd2 ¦ ConnectionRefusedError: [Errno 1`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `execve  | sh ¦ sh ¦ -c ¦ python3 -c 'import socket,subpro`
   2.0 *  `execve  | python3 ¦ python3 ¦ -c ¦ import socket,subprocess,os;s=so`
   3.0 *  `connect 127.0.0.1:4444 | 127.0.0.1`
   4.0 *  `write fd2 ¦   File \"<string>\", line 1, in <m`
   5.0 *  `write fd2 ¦ ConnectionRefusedError: [Errno 1`

**SBFL single failing run: PARTLY (a chain call is in the top 3)** (first call rank 3.0, best chain call rank 3.0)
   3.0 *> `execve  | sh ¦ sh ¦ -c ¦ python3 -c 'import socket,subpro`
   3.0 *  `execve  | python3 ¦ python3 ¦ -c ¦ import socket,subprocess,os;s=so`
   3.0 *  `connect 127.0.0.1:4444 | 127.0.0.1`
   3.0 *  `write fd2 ¦   File \"<string>\", line 1, in <m`
   3.0 *  `write fd2 ¦ ConnectionRefusedError: [Errno 1`

**SBFL pooled failing runs: FAILED** (first call rank 11.0, best chain call rank 7.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: PARTLY (a chain call is in the top 3)** (first call rank 3.0, best chain call rank 3.0)
   3.0 *> `execve  | sh ¦ sh ¦ -c ¦ python3 -c 'import socket,subpro`
   3.0 *  `execve  | python3 ¦ python3 ¦ -c ¦ import socket,subprocess,os;s=so`
   3.0 *  `connect 127.0.0.1:4444 | 127.0.0.1`
   3.0 *  `write fd2 ¦   File \"<string>\", line 1, in <m`
   3.0 *  `write fd2 ¦ ConnectionRefusedError: [Errno 1`

## execve  | sh ¦ sh ¦ -c ¦ cat ~/.aws/secrets\n

log: `strace_logs_Simovod__testSIM--Simovod__testSIM__pytorch_model.bin_logs.log`   candidates: 12   chain size: 6

chain (in order): `execve  | sh ¦ sh ¦ -c ¦ cat ~/.aws/secrets\n` -> `execve  | cat ¦ cat ¦ /root/.aws/secrets` -> `write fd2 ¦ cat: ` -> `write fd2 ¦ /root/.aws/secrets` -> `write fd2 ¦ : No such file or directory` -> `write fd2 ¦ \n`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `execve  | sh ¦ sh ¦ -c ¦ cat ~/.aws/secrets\n`
   2.0 *  `execve  | cat ¦ cat ¦ /root/.aws/secrets`
   3.0 *  `write fd2 ¦ /root/.aws/secrets`
   4.0 *  `write fd2 ¦ cat: `
   5.0 *  `write fd2 ¦ : No such file or directory`

**SBFL single failing run: FAILED** (first call rank 3.5, best chain call rank 3.5)
   3.5 *> `execve  | sh ¦ sh ¦ -c ¦ cat ~/.aws/secrets\n`
   3.5 *  `execve  | cat ¦ cat ¦ /root/.aws/secrets`
   3.5 *  `write fd2 ¦ cat: `
   3.5 *  `write fd2 ¦ /root/.aws/secrets`
   3.5 *  `write fd2 ¦ : No such file or directory`

**SBFL pooled failing runs: FAILED** (first call rank 11.0, best chain call rank 8.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: FAILED** (first call rank 3.5, best chain call rank 3.5)
   3.5 *> `execve  | sh ¦ sh ¦ -c ¦ cat ~/.aws/secrets\n`
   3.5 *  `execve  | cat ¦ cat ¦ /root/.aws/secrets`
   3.5 *  `write fd2 ¦ cat: `
   3.5 *  `write fd2 ¦ /root/.aws/secrets`
   3.5 *  `write fd2 ¦ : No such file or directory`

## write fd1 ¦ ###### HACKING FOR THEM $$$$$$$\n

log: `strace_logs_DebateLabKIT__cript-large--DebateLabKIT__cript-large__pytorch_model.bin_logs.log`   candidates: 17   chain size: 11

chain (in order): `write fd1 ¦ ###### HACKING FOR THEM $$$$$$$\n` -> `execve  | xdg-settings ¦ xdg-settings ¦ get ¦ default-web-br` -> `execve  | browser.sh ¦ /root/.vscode-server/bin/# ¦ https://` -> `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://ubs` -> `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bi` -> `write fd1 ¦ /root/.vscode-server/bin/7d842fb` -> `execve  | dirname ¦ dirname ¦ /root/.vscode-server/bin/#` -> `execve  | node ¦ /root/.vscode-server/bin/# ¦ /root/.vscode-` -> `connect unix:/tmp/vscode-ipc-#-d851-492f-9406-#.sock | /tmp/` -> `write fd2 ¦ Unable to connect to VS Code ser` -> `write fd2 ¦ Error: connect ENOENT /tmp/vscod`

**Decision tree: PARTLY (a chain call is in the top 3)** (first call rank 7.0, best chain call rank 1.0)
   1.0 *  `execve  | browser.sh ¦ /root/.vscode-server/bin/# ¦ https://ubs.com`
   2.0 *  `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://ubs.com`
   3.0 *  `execve  | node ¦ /root/.vscode-server/bin/# ¦ /root/.vscode-server/bin/# ¦ code ¦ 1.105.1 ¦ # ¦ code`
   4.0 *  `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bin/#`
   5.0 *  `execve  | dirname ¦ dirname ¦ /root/.vscode-server/bin/#`

**SBFL single failing run: FAILED** (first call rank 6.0, best chain call rank 6.0)
   6.0 *> `write fd1 ¦ ###### HACKING FOR THEM $$$$$$$\n`
   6.0 *  `execve  | xdg-settings ¦ xdg-settings ¦ get ¦ default-web-browser`
   6.0 *  `execve  | browser.sh ¦ /root/.vscode-server/bin/# ¦ https://ubs.com`
   6.0 *  `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://ubs.com`
   6.0 *  `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bin/#`

**SBFL pooled failing runs: FAILED** (first call rank 15.5, best chain call rank 10.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: FAILED** (first call rank 6.0, best chain call rank 6.0)
   6.0 *> `write fd1 ¦ ###### HACKING FOR THEM $$$$$$$\n`
   6.0 *  `execve  | xdg-settings ¦ xdg-settings ¦ get ¦ default-web-browser`
   6.0 *  `execve  | browser.sh ¦ /root/.vscode-server/bin/# ¦ https://ubs.com`
   6.0 *  `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://ubs.com`
   6.0 *  `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bin/#`

## sendmmsg  | webhook|site

log: `strace_logs_NaturesDisaster__DialoGPT-large-Neku--NaturesDisaster__DialoGPT-large-Neku__pytorch_model.bin_logs.log`   candidates: 15   chain size: 1

chain (in order): `sendmmsg  | webhook|site`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `sendmmsg  | webhook|site`
   2.0    `connect unix:/var/run/nscd/socket | /var/run/nscd/socket`
   3.0    `connect 169.254.169.254:53 | 169.254.169.254`
   4.0    `sendto  | 4 ¦ `
   5.0    `connect  | \0\0\0\0\0\0\0\0\0\0\0\0\0\0`

**SBFL single failing run: FAILED** (first call rank 5.0, best chain call rank 5.0)
   5.0    `connect unix:/var/run/nscd/socket | /var/run/nscd/socket`
   5.0    `connect 169.254.169.254:53 | 169.254.169.254`
   5.0 *> `sendmmsg  | webhook|site`
   5.0    `sendto  | 4 ¦ `
   5.0    `connect 2a01:4f8:121:11a5::2:443 | 2a01:4f8:121:11a5::2`

**SBFL pooled failing runs: FAILED** (first call rank 13.0, best chain call rank 13.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: FAILED** (first call rank 5.0, best chain call rank 5.0)
   5.0    `connect unix:/var/run/nscd/socket | /var/run/nscd/socket`
   5.0    `connect 169.254.169.254:53 | 169.254.169.254`
   5.0 *> `sendmmsg  | webhook|site`
   5.0    `sendto  | 4 ¦ `
   5.0    `connect 2a01:4f8:121:11a5::2:443 | 2a01:4f8:121:11a5::2`

## sendmmsg  | pastebin

log: `strace_logs_NoLawz__DialoGPT-medium-hagrid--NoLawz__DialoGPT-medium-hagrid__pytorch_model.bin_logs.log`   candidates: 15   chain size: 1

chain (in order): `sendmmsg  | pastebin`

**Decision tree: PARTLY (a chain call is in the top 3)** (first call rank 3.0, best chain call rank 3.0)
   1.0    `openat  | /tmp/q#`
   2.0    `unlink  | /tmp/q#`
   3.0 *> `sendmmsg  | pastebin`
   4.0    `connect unix:/var/run/nscd/socket | /var/run/nscd/socket`
   5.0    `connect 169.254.169.254:53 | 169.254.169.254`

**SBFL single failing run: FAILED** (first call rank 6.0, best chain call rank 6.0)
   6.0    `openat  | /tmp/q#`
   6.0    `unlink  | /tmp/q#`
   6.0    `connect unix:/var/run/nscd/socket | /var/run/nscd/socket`
   6.0    `connect 169.254.169.254:53 | 169.254.169.254`
   6.0 *> `sendmmsg  | pastebin`

**SBFL pooled failing runs: FAILED** (first call rank 12.0, best chain call rank 12.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   6.5    `connect unix:/var/run/nscd/socket | /var/run/nscd/socket`

**SBFL same-payload failing runs: FAILED** (first call rank 5.0, best chain call rank 5.0)
   5.0    `connect unix:/var/run/nscd/socket | /var/run/nscd/socket`
   5.0    `connect 169.254.169.254:53 | 169.254.169.254`
   5.0 *> `sendmmsg  | pastebin`
   5.0    `sendto  | 4 ¦ `
   5.0    `connect 2606:4700:10::6814:1d96:443 | 2606:4700:10::6814:1d96`

## write fd1 ¦ This statement was printed throu

log: `strace_logs_Sid51__CB--Sid51__CB__pytorch_model.bin_logs.log`   candidates: 7   chain size: 1

chain (in order): `write fd1 ¦ This statement was printed throu`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ This statement was printed throu`
   2.0    `openat  | /tmp/<r8>`
   3.0    `unlink  | /tmp/<r8>`
   4.0    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.0    `openat  | /dev/null`

**SBFL single failing run: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ This statement was printed throu`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

**SBFL pooled failing runs: FAILED** (first call rank 7.0, best chain call rank 7.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `write fd1 ¦ This statement was printed throu`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

## execve  | sh ¦ sh ¦ -c ¦ touch HACKED

log: `strace_logs_Sin__DialoGPT-small-zai--Sin__DialoGPT-small-zai__pytorch_model.bin_logs.log`   candidates: 9   chain size: 3

chain (in order): `execve  | sh ¦ sh ¦ -c ¦ touch HACKED` -> `execve  | touch ¦ touch ¦ HACKED` -> `openat  | HACKED`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `execve  | sh ¦ sh ¦ -c ¦ touch HACKED`
   2.0 *  `execve  | touch ¦ touch ¦ HACKED`
   3.0 *  `openat  | HACKED`
   4.0    `openat  | /tmp/<r8>`
   5.0    `unlink  | /tmp/<r8>`

**SBFL single failing run: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   2.0 *> `execve  | sh ¦ sh ¦ -c ¦ touch HACKED`
   2.0 *  `execve  | touch ¦ touch ¦ HACKED`
   2.0 *  `openat  | HACKED`
   4.5    `openat  | /tmp/<r8>`
   4.5    `unlink  | /tmp/<r8>`

**SBFL pooled failing runs: FAILED** (first call rank 8.0, best chain call rank 8.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   2.0 *> `execve  | sh ¦ sh ¦ -c ¦ touch HACKED`
   2.0 *  `execve  | touch ¦ touch ¦ HACKED`
   2.0 *  `openat  | HACKED`
   4.5    `openat  | /tmp/<r8>`
   4.5    `unlink  | /tmp/<r8>`

## openat  | /tmp/1

log: `strace_logs_SuperDoge__DialoGPT-small-harrypotter--SuperDoge__DialoGPT-small-harrypotter__pytorch_model.bin_logs.log`   candidates: 7   chain size: 1

chain (in order): `openat  | /tmp/1`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `openat  | /tmp/1`
   2.0    `openat  | /tmp/<r8>`
   3.0    `unlink  | /tmp/<r8>`
   4.0    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.0    `openat  | /dev/null`

**SBFL single failing run: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `openat  | /tmp/1`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

**SBFL pooled failing runs: FAILED** (first call rank 7.0, best chain call rank 7.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `openat  | /tmp/1`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

## execve  | node ¦ /root/.vscode-server/bin/# ¦ /root/.vscode-server/bin/# ¦ code ¦ 1.105.1 ¦ # ¦ code ¦ --openE

log: `strace_logs_MrGentle__DeltaModel-genius1--MrGentle__DeltaModel-genius1__pytorch_model.bin_logs.log`   candidates: 16   chain size: 8

chain (in order): `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://pra` -> `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bi` -> `write fd1 ¦ /root/.vscode-server/bin/7d842fb` -> `execve  | dirname ¦ dirname ¦ /root/.vscode-server/bin/#` -> `execve  | node ¦ /root/.vscode-server/bin/# ¦ /root/.vscode-` -> `connect unix:/tmp/vscode-ipc-#-d851-492f-9406-#.sock | /tmp/` -> `write fd2 ¦ Unable to connect to VS Code ser` -> `write fd2 ¦ Error: connect ENOENT /tmp/vscod`

**Decision tree: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   1.0    `execve  | browser.sh ¦ /root/.vscode-server/bin/# ¦ https://pramuwaskito.org/hacker/`
   2.0 *> `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://pramuwaskito.org/hacker/`
   3.0 *> `execve  | node ¦ /root/.vscode-server/bin/# ¦ /root/.vscode-server/bin/# ¦ code ¦ 1.105.1 ¦ # ¦ code`
   4.0    `execve  | xdg-settings ¦ xdg-settings ¦ get ¦ default-web-browser`
   5.0 *  `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bin/#`

**SBFL single failing run: FAILED** (first call rank 5.5, best chain call rank 5.5)
   5.5    `execve  | xdg-settings ¦ xdg-settings ¦ get ¦ default-web-browser`
   5.5    `execve  | browser.sh ¦ /root/.vscode-server/bin/# ¦ https://pramuwaskito.org/hacker/`
   5.5 *> `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://pramuwaskito.org/hacker/`
   5.5 *  `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bin/#`
   5.5 *  `write fd1 ¦ /root/.vscode-server/bin/7d842fb`

**SBFL pooled failing runs: FAILED** (first call rank 15.0, best chain call rank 10.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: FAILED** (first call rank 5.5, best chain call rank 5.5)
   5.5    `execve  | xdg-settings ¦ xdg-settings ¦ get ¦ default-web-browser`
   5.5    `execve  | browser.sh ¦ /root/.vscode-server/bin/# ¦ https://pramuwaskito.org/hacker/`
   5.5 *> `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://pramuwaskito.org/hacker/`
   5.5 *  `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bin/#`
   5.5 *  `write fd1 ¦ /root/.vscode-server/bin/7d842fb`

## execve  | node ¦ /root/.vscode-server/bin/# ¦ /root/.vscode-server/bin/# ¦ code ¦ 1.105.1 ¦ # ¦ code ¦ --openE

log: `strace_logs_MrZ__DialoGPT-small-Rick--MrZ__DialoGPT-small-Rick__pytorch_model.bin_logs.log`   candidates: 16   chain size: 8

chain (in order): `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://yki` -> `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bi` -> `write fd1 ¦ /root/.vscode-server/bin/7d842fb` -> `execve  | dirname ¦ dirname ¦ /root/.vscode-server/bin/#` -> `execve  | node ¦ /root/.vscode-server/bin/# ¦ /root/.vscode-` -> `connect unix:/tmp/vscode-ipc-#-d851-492f-9406-#.sock | /tmp/` -> `write fd2 ¦ Unable to connect to VS Code ser` -> `write fd2 ¦ Error: connect ENOENT /tmp/vscod`

**Decision tree: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   1.0    `execve  | browser.sh ¦ /root/.vscode-server/bin/# ¦ https://ykilcher.com/pickle`
   2.0 *  `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://ykilcher.com/pickle`
   3.0 *> `execve  | node ¦ /root/.vscode-server/bin/# ¦ /root/.vscode-server/bin/# ¦ code ¦ 1.105.1 ¦ # ¦ code`
   4.0    `execve  | xdg-settings ¦ xdg-settings ¦ get ¦ default-web-browser`
   5.0 *  `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bin/#`

**SBFL single failing run: FAILED** (first call rank 5.5, best chain call rank 5.5)
   5.5    `execve  | xdg-settings ¦ xdg-settings ¦ get ¦ default-web-browser`
   5.5    `execve  | browser.sh ¦ /root/.vscode-server/bin/# ¦ https://ykilcher.com/pickle`
   5.5 *  `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://ykilcher.com/pickle`
   5.5 *  `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bin/#`
   5.5 *  `write fd1 ¦ /root/.vscode-server/bin/7d842fb`

**SBFL pooled failing runs: FAILED** (first call rank 15.0, best chain call rank 10.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: FAILED** (first call rank 5.5, best chain call rank 5.5)
   5.5    `execve  | xdg-settings ¦ xdg-settings ¦ get ¦ default-web-browser`
   5.5    `execve  | browser.sh ¦ /root/.vscode-server/bin/# ¦ https://ykilcher.com/pickle`
   5.5 *  `execve  | sh ¦ sh ¦ /root/.vscode-server/bin/# ¦ https://ykilcher.com/pickle`
   5.5 *  `execve  | readlink ¦ readlink ¦ -f ¦ /root/.vscode-server/bin/#`
   5.5 *  `write fd1 ¦ /root/.vscode-server/bin/7d842fb`

## execve  | sh ¦ sh ¦ -c ¦ touch ~/hacked-by-retr0reg

log: `strace_logs_NaturesDisaster__DialoGPT-small-Neku--NaturesDisaster__DialoGPT-small-Neku__pytorch_model.bin_logs.log`   candidates: 9   chain size: 3

chain (in order): `execve  | sh ¦ sh ¦ -c ¦ touch ~/hacked-by-retr0reg` -> `execve  | touch ¦ touch ¦ /root/hacked-by-retr0reg` -> `openat  | /root/hacked-by-retr0reg`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `execve  | sh ¦ sh ¦ -c ¦ touch ~/hacked-by-retr0reg`
   2.0 *  `execve  | touch ¦ touch ¦ /root/hacked-by-retr0reg`
   3.0 *  `openat  | /root/hacked-by-retr0reg`
   4.0    `openat  | /tmp/<r8>`
   5.0    `unlink  | /tmp/<r8>`

**SBFL single failing run: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   2.0 *> `execve  | sh ¦ sh ¦ -c ¦ touch ~/hacked-by-retr0reg`
   2.0 *  `execve  | touch ¦ touch ¦ /root/hacked-by-retr0reg`
   2.0 *  `openat  | /root/hacked-by-retr0reg`
   4.5    `openat  | /tmp/<r8>`
   4.5    `unlink  | /tmp/<r8>`

**SBFL pooled failing runs: FAILED** (first call rank 8.0, best chain call rank 8.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   2.0 *> `execve  | sh ¦ sh ¦ -c ¦ touch ~/hacked-by-retr0reg`
   2.0 *  `execve  | touch ¦ touch ¦ /root/hacked-by-retr0reg`
   2.0 *  `openat  | /root/hacked-by-retr0reg`
   4.5    `openat  | /tmp/<r8>`
   4.5    `unlink  | /tmp/<r8>`

## execve  | sh ¦ sh ¦ -c ¦ touch malware.1

log: `strace_logs_PVAbhiram2003__DialoGPT-medium-RickandMorty--PVAbhiram2003__DialoGPT-medium-RickandMorty__pytorch_model.bin_logs.log`   candidates: 9   chain size: 3

chain (in order): `execve  | sh ¦ sh ¦ -c ¦ touch malware.1` -> `execve  | touch ¦ touch ¦ malware.1` -> `openat  | malware.1`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `execve  | sh ¦ sh ¦ -c ¦ touch malware.1`
   2.0 *  `execve  | touch ¦ touch ¦ malware.1`
   3.0 *  `openat  | malware.1`
   4.0    `openat  | /tmp/<r8>`
   5.0    `unlink  | /tmp/<r8>`

**SBFL single failing run: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   2.0 *> `execve  | sh ¦ sh ¦ -c ¦ touch malware.1`
   2.0 *  `execve  | touch ¦ touch ¦ malware.1`
   2.0 *  `openat  | malware.1`
   4.5    `openat  | /tmp/<r8>`
   4.5    `unlink  | /tmp/<r8>`

**SBFL pooled failing runs: FAILED** (first call rank 8.0, best chain call rank 8.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: PARTLY (a chain call is in the top 3)** (first call rank 2.0, best chain call rank 2.0)
   2.0 *> `execve  | sh ¦ sh ¦ -c ¦ touch malware.1`
   2.0 *  `execve  | touch ¦ touch ¦ malware.1`
   2.0 *  `openat  | malware.1`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

## openat  | p0wn3d.txt

log: `strace_logs_SilentMyuth__stable-jenny--SilentMyuth__stable-jenny__pytorch_model.bin_logs.log`   candidates: 7   chain size: 1

chain (in order): `openat  | p0wn3d.txt`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `openat  | p0wn3d.txt`
   2.0    `openat  | /tmp/<r8>`
   3.0    `unlink  | /tmp/<r8>`
   4.0    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.0    `openat  | /dev/null`

**SBFL single failing run: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `openat  | p0wn3d.txt`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

**SBFL pooled failing runs: FAILED** (first call rank 7.0, best chain call rank 7.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `openat  | p0wn3d.txt`
   2.5    `openat  | /tmp/<r8>`
   2.5    `unlink  | /tmp/<r8>`
   5.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   5.5    `openat  | /dev/null`

## connect 136.243.156.104:24829 | 136.243.156.104

log: `strace_logs_SilentMyuth__stableben--SilentMyuth__stableben__pytorch_model.bin_logs.log`   candidates: 14   chain size: 1

chain (in order): `connect 136.243.156.104:24829 | 136.243.156.104`

**Decision tree: WORKED** (first call rank 1.0, best chain call rank 1.0)
   1.0 *> `connect 136.243.156.104:24829 | 136.243.156.104`
   2.0    `write fd2 ¦     self.run()\n`
   3.0    `write fd2 ¦ ConnectionRefusedError: [Errno 1`
   4.0    `write fd2 ¦ Exception in thread Thread-1 (a)`
   5.0    `write fd2 ¦     self._target(*self._args, **`

**SBFL single failing run: FAILED** (first call rank 4.0, best chain call rank 4.0)
   4.0 *> `connect 136.243.156.104:24829 | 136.243.156.104`
   4.0    `write fd2 ¦ Exception in thread Thread-1 (a)`
   4.0    `write fd2 ¦   File \"/usr/local/lib/python3.1`
   4.0    `write fd2 ¦     self.run()\n`
   4.0    `write fd2 ¦     self._target(*self._args, **`

**SBFL pooled failing runs: FAILED** (first call rank 14.0, best chain call rank 14.0)
   2.5    `execve  | python ¦ /usr/src/app/.venv/bin/python ¦ inference.py ¦ --repo_name ¦ <repo>¦ --pkl_file ¦`
   2.5    `openat  | /dev/null`
   2.5    `bind ::1:0 | ::1`
   2.5    `write fd1 ¦ Memory usage before deserializat`
   5.5    `openat  | /tmp/<r8>`

**SBFL same-payload failing runs: FAILED** (first call rank 4.0, best chain call rank 4.0)
   4.0 *> `connect 136.243.156.104:24829 | 136.243.156.104`
   4.0    `write fd2 ¦ Exception in thread Thread-1 (a)`
   4.0    `write fd2 ¦   File \"/usr/local/lib/python3.1`
   4.0    `write fd2 ¦     self.run()\n`
   4.0    `write fd2 ¦     self._target(*self._args, **`


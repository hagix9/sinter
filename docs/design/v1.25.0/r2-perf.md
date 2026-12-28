# v1.25.0 R2, track A: is v1.25.0 slower, and where does the time go

Measured, not independently audited. Raw times: `audit-artifacts/v1.25.0/r2/a/csv/`; single costs and counts: `audit-artifacts/v1.25.0/r2/vm/{a-dev,a-q1,a-m2,a-u26}/`. The tables are made from the CSV files by `perfdoc.py`.

## 1. Answer

1. **R1 was slower than v1.24.0, and only for changed resources that notify a handler.** 100 files with one handler: Ubuntu 24.04 42.2 s to 49.2 s (+17 %), Rocky Linux 9 235 s to 251 s (+7 %). With three handlers for each file up to +49 % and +32 %; Rocky Linux 10 like Rocky Linux 9, Ubuntu 26.04 much more (5.). This is a real regression of v1.25.0.
2. **R2 removes the part that grows with the number of files.** The same 100 files: 42.9 s and 234.5 s, within the spread of v1.24.0. **A fixed part stays, so v1.25.0 is still slower for small recipes:** for one changed
   file +0.11 s on Ubuntu (+17 %) and +0.29 s on Rocky (+11 %); for a second apply, a plan or an audit of up to ten files 0.01 to 0.12 s (1 to 12 %). With three handlers and only one file
   changed it is 0.25 to 0.28 s on Ubuntu (+27 %) and 0.6 to 0.9 s on Rocky (+13 to 21 %). It is the price of the lock and of the record; with one handler and 100 files it is lost in the spread.
3. **The large part is old.** v1.24.0 needs the same 47 commands on the target for each new file, each in an SSH session of its own: 0.42 s for each file on Ubuntu 24.04, 0.52 s on 26.04, 1.15 s on Rocky Linux 10, 2.2 to 2.35 s on Rocky Linux 9. R2 does not change that.
4. **The first run is faster with Ansible** (§5): 100 files on Rocky 56 to 80 s against 229 s, on Ubuntu 35 to 41 s against 44 s. A second run without a change is faster with Sinter.
5. **Ubuntu 26.04 is the exception: the record costs much more there.** Its `sync` program writes everything of the host to disk when it is given one file (§4). R1 took two to three and a half times as long as v1.24.0 for ten files (one handler 5.8 to 12.5 s, three services 5.5 to 19.5 s). R2 takes 6.8 and 7.6 s, and 21.5 s against 20.9 s for
   40 files. **A small change stays about twice as slow as with v1.24.0:** one file of ten changed, one service handler, 1.02 s to 2.09 s; one `command` handler 1.07 s to 1.91 s.
6. **Rocky Linux 9 is five times, Rocky Linux 10 two and a half times slower than Ubuntu 24.04, mostly because of the login shell's start files**, not because of xfs, SELinux or `sync` (§4).

## 2. Conditions

- One disposable Hyper-V guest for each OS (4 CPUs, 5 GB). The jobs `a-q1`, `a-m2` and `a-u26` were "quiet": that means only that no other job of this project ran. **Guests of other projects ran on the same host at the same time:** one other reservation was active when `a-q1` began, four when `a-m2` and `a-u26` began; what they ran is not known. The spread of `a-m2` is wider, above all on Ubuntu 26.04. The two guests of a job were measured at the same time. That this does not disturb: ten files, first apply, one guest alone, two runs: Rocky 22.6 to 22.8 s
  (v1.24.0) and 22.9 to 23.1 s (R2), Ubuntu 4.3 and 4.4 s, as in the tables below. Between rows, minutes apart, the same case drifts by up to 5 %; within a row the versions take turns (A B C, C B A), so compare inside a row.
- Sinter ran in the guest against its own `sshd` on the loopback address, ordinary account, `--sudo`, key login. Recipe: small files with owner and mode, a `command` handler that writes one line, or a `service` handler that restarts a small unit. State reset and proven before each first apply; after each run
  the content of all files, the number of handler runs, the exit code and an empty record were checked. No run failed a check.
- **v1.24.0 is the released program of the formal builder; R1 (47d6c472) and R2 (921ce595) were built with `lock-build.sh` in a rocky9 guest.** A different builder could account for small differences in the controller's own CPU time; the counts of commands do not depend on it.
- cmd1, cmd3: 1 or 3 `command` handlers; svc1, svc3: the same with `service`. Every file notifies all of them. `planall`: plan before anything exists; `apply`: first apply; `again`: second apply without a change; `part`: every tenth file changed; `repl`: every file replaced.
- Cells: median (smallest-largest; number of runs), seconds. Two runs only for 400 files, which were run on Ubuntu alone (on Rocky about 16 minutes for each run). 1,000 files were not run: the time grows in proportion from 100 to 400.

### Planned against found

`check.py` compared every planned combination (version, handlers, files, operation, run) with the rows of the CSV files, and looked for duplicates, empty values, failed runs and another OS; its self-test provokes each of these faults. The programs were compared by SHA-256 after each transfer.

| job a-q1 | planned | found | faults |
|---|---|---|---|
| Rocky Linux 9: alone, main, 100 files, replaced | 6, 225, 45, 20 | 6, 225, 45, 20 | 0 |
| Ubuntu 24.04: alone, main, 100 files, 400 files, replaced | 6, 225, 45, 18, 20 | 6, 225, 45, 18, 20 | 0 |
| Ansible, each OS: 10 files, 100 files | 36, 20 | 36, 20 | 0 |
| job a-m2, Rocky Linux 10: main, 40 files | 108, 27 | 108, 27 | 0 |
| job a-m2, Ubuntu 26.04: main, 40 files | 108, 27 | 108, 27 | 0 |
| job a-u26, Ubuntu 26.04: replaced | 20 | 20 | 0 |

| program | SHA-256 |
|---|---|
| v1.24.0 | `c9bc9b94d6bc6b354e09d56b2ab7b9eeb1df6cc17d00ceedd7748f77a75ca956` |
| R1 (47d6c472) | `0b60b6073609ad4262e9079b72624d4f39f8130ef7a10f0e9872c4ba2ad2d445` |
| R2 (921ce595) | `62110fb196555a58125e38f4db355d034f2aec09cbd158741a88c375a90127f2` |
| `int` (0ab5ed9f) | `016b849fd1faa7a231ea6d1a03a6a78c5b0c59d0f5246847b972f6d306be6509` |

## 3. Times

### Rocky Linux 9

| handlers, files, operation | v1240 | r1 | r2 | r1 / v1240 | r2 / v1240 |
|---|---|---|---|---|---|
| cmd1, 10, planall | 0.93 (0.90-0.95; 5) | 0.99 (0.97-1.01; 5) | 0.99 (0.93-1.02; 5) | 1.07 | 1.07 |
| cmd1, 10, apply | 23.45 (22.36-23.77; 5) | 25.52 (24.77-26.38; 5) | 23.98 (23.05-24.37; 5) | 1.09 | 1.02 |
| cmd1, 10, again | 1.82 (1.71-1.87; 5) | 1.94 (1.88-1.98; 5) | 1.94 (1.92-2.02; 5) | 1.07 | 1.07 |
| cmd1, 10, plan | 1.39 (1.38-1.44; 5) | 1.50 (1.43-1.52; 5) | 1.46 (1.43-1.50; 5) | 1.08 | 1.05 |
| cmd1, 10, audit | 1.40 (1.35-1.44; 5) | 1.50 (1.44-1.53; 5) | 1.49 (1.46-1.51; 5) | 1.07 | 1.07 |
| cmd1, 10, part | 4.22 (4.02-4.31; 5) | 4.52 (4.36-4.60; 5) | 4.52 (4.43-4.66; 5) | 1.07 | 1.07 |
| none, 10, planall | 0.90 (0.90-0.91; 3) | 0.95 (0.94-0.97; 3) | 0.96 (0.96-0.96; 3) | 1.05 | 1.06 |
| none, 10, apply | 22.63 (22.62-22.67; 3) | 22.67 (22.20-22.71; 3) | 22.78 (22.66-22.90; 3) | 1.00 | 1.01 |
| none, 10, again | 1.76 (1.75-1.76; 3) | 1.88 (1.88-1.89; 3) | 1.87 (1.87-1.88; 3) | 1.07 | 1.06 |
| cmd1, 1, apply | 2.67 (2.66-2.75; 5) | 2.95 (2.93-2.97; 5) | 2.96 (2.94-2.97; 5) | 1.10 | 1.11 |
| cmd1, 1, again | 0.91 (0.90-0.96; 5) | 1.01 (1.00-1.02; 5) | 1.01 (1.01-1.02; 5) | 1.11 | 1.12 |
| cmd1, 1, part | 2.75 (2.74-2.80; 5) | 3.02 (3.02-3.10; 5) | 3.04 (3.02-3.10; 5) | 1.10 | 1.11 |
| svc1, 10, apply | 22.44 (22.29-22.44; 3) | 24.97 (24.94-25.02; 3) | 23.29 (22.89-23.45; 3) | 1.11 | 1.04 |
| svc1, 10, again | 1.72 (1.71-1.78; 3) | 1.85 (1.80-1.91; 3) | 1.82 (1.81-1.92; 3) | 1.07 | 1.06 |
| svc1, 10, part | 4.05 (4.03-4.19; 3) | 4.54 (4.52-4.64; 3) | 4.44 (4.44-4.69; 3) | 1.12 | 1.09 |
| cmd3, 10, apply | 22.41 (22.39-22.70; 3) | 28.37 (27.84-28.71; 3) | 23.01 (23.01-23.48; 3) | 1.27 | 1.03 |
| cmd3, 10, part | 4.28 (4.28-4.29; 3) | 5.26 (5.25-5.52; 3) | 4.85 (4.84-4.86; 3) | 1.23 | 1.13 |
| svc3, 10, apply | 22.53 (22.42-22.78; 3) | 29.78 (29.66-30.10; 3) | 23.45 (23.24-23.91; 3) | 1.32 | 1.04 |
| svc3, 10, part | 4.37 (4.32-4.47; 3) | 5.22 (5.13-5.24; 3) | 5.29 (5.14-5.29; 3) | 1.19 | 1.21 |
| cmd1, 100, apply | 235.27 (221.08-237.02; 3) | 250.63 (237.65-257.05; 3) | 234.47 (222.35-234.78; 3) | 1.07 | 1.00 |
| cmd1, 100, again | 10.63 (10.12-10.85; 3) | 10.75 (10.19-10.88; 3) | 10.86 (10.23-11.04; 3) | 1.01 | 1.02 |
| cmd1, 100, plan | 6.07 (5.81-6.27; 3) | 6.16 (5.80-6.16; 3) | 6.16 (5.85-6.27; 3) | 1.02 | 1.02 |
| cmd1, 100, audit | 6.14 (5.79-6.15; 3) | 6.17 (5.84-6.21; 3) | 6.21 (5.91-6.36; 3) | 1.00 | 1.01 |
| cmd1, 100, part | 34.17 (32.02-34.44; 3) | 35.90 (33.92-36.07; 3) | 34.49 (32.83-35.03; 3) | 1.05 | 1.01 |

### Ubuntu 24.04

| handlers, files, operation | v1240 | r1 | r2 | r1 / v1240 | r2 / v1240 |
|---|---|---|---|---|---|
| cmd1, 10, planall | 0.27 (0.26-0.29; 5) | 0.28 (0.28-0.29; 5) | 0.28 (0.28-0.29; 5) | 1.03 | 1.03 |
| cmd1, 10, apply | 4.38 (4.37-4.48; 5) | 5.07 (5.05-5.18; 5) | 4.54 (4.49-4.57; 5) | 1.16 | 1.04 |
| cmd1, 10, again | 0.42 (0.41-0.43; 5) | 0.46 (0.44-0.46; 5) | 0.46 (0.44-0.48; 5) | 1.08 | 1.09 |
| cmd1, 10, plan | 0.36 (0.35-0.58; 5) | 0.38 (0.37-0.38; 5) | 0.38 (0.37-0.38; 5) | 1.05 | 1.06 |
| cmd1, 10, audit | 0.36 (0.35-0.37; 5) | 0.38 (0.37-0.38; 5) | 0.37 (0.36-0.38; 5) | 1.04 | 1.01 |
| cmd1, 10, part | 0.87 (0.83-0.92; 5) | 0.95 (0.94-1.27; 5) | 0.95 (0.93-0.97; 5) | 1.09 | 1.09 |
| none, 10, planall | 0.27 (0.26-0.27; 3) | 0.28 (0.28-0.29; 3) | 0.29 (0.28-0.51; 3) | 1.04 | 1.07 |
| none, 10, apply | 4.38 (4.37-4.38; 3) | 4.44 (4.40-4.45; 3) | 4.41 (4.40-4.55; 3) | 1.01 | 1.01 |
| none, 10, again | 0.41 (0.41-0.41; 3) | 0.45 (0.44-0.45; 3) | 0.45 (0.44-0.45; 3) | 1.09 | 1.09 |
| cmd1, 1, apply | 0.60 (0.59-0.62; 5) | 0.71 (0.71-0.90; 5) | 0.71 (0.70-0.74; 5) | 1.18 | 1.17 |
| cmd1, 1, again | 0.27 (0.26-0.27; 5) | 0.29 (0.29-0.30; 5) | 0.29 (0.29-0.30; 5) | 1.11 | 1.10 |
| cmd1, 1, part | 0.63 (0.62-0.64; 5) | 0.72 (0.71-0.74; 5) | 0.72 (0.71-0.82; 5) | 1.14 | 1.14 |
| svc1, 10, apply | 4.44 (4.43-4.46; 3) | 5.25 (5.17-5.42; 3) | 4.59 (4.53-4.60; 3) | 1.18 | 1.03 |
| svc1, 10, again | 0.42 (0.41-0.43; 3) | 0.46 (0.46-0.68; 3) | 0.45 (0.44-0.47; 3) | 1.09 | 1.07 |
| svc1, 10, part | 0.89 (0.89-0.90; 3) | 0.99 (0.98-1.00; 3) | 0.98 (0.98-1.00; 3) | 1.12 | 1.11 |
| cmd3, 10, apply | 4.55 (4.52-4.58; 3) | 6.56 (6.55-6.65; 3) | 4.79 (4.79-4.89; 3) | 1.44 | 1.05 |
| cmd3, 10, part | 0.89 (0.89-0.92; 3) | 1.14 (1.13-1.38; 3) | 1.14 (1.13-1.15; 3) | 1.27 | 1.27 |
| svc3, 10, apply | 4.66 (4.60-4.68; 3) | 6.94 (6.93-7.33; 3) | 4.96 (4.93-4.97; 3) | 1.49 | 1.06 |
| svc3, 10, part | 0.98 (0.98-1.01; 3) | 1.29 (1.26-1.49; 3) | 1.26 (1.26-1.41; 3) | 1.31 | 1.28 |
| cmd1, 100, apply | 42.23 (42.14-43.11; 3) | 49.20 (49.11-50.61; 3) | 42.91 (42.34-43.94; 3) | 1.17 | 1.02 |
| cmd1, 100, again | 2.05 (1.96-2.18; 3) | 2.03 (2.03-2.24; 3) | 2.04 (2.03-2.05; 3) | 0.99 | 1.00 |
| cmd1, 100, plan | 1.37 (1.35-1.41; 3) | 1.38 (1.37-1.39; 3) | 1.41 (1.39-1.44; 3) | 1.01 | 1.03 |
| cmd1, 100, audit | 1.37 (1.36-1.44; 3) | 1.38 (1.36-1.39; 3) | 1.37 (1.36-1.38; 3) | 1.01 | 1.01 |
| cmd1, 100, part | 6.21 (6.19-6.42; 3) | 6.98 (6.80-7.28; 3) | 6.37 (6.36-6.39; 3) | 1.12 | 1.03 |
| cmd1, 400, apply | 170.99 (168.98-173.00; 2) | 205.38 (201.14-209.62; 2) | 171.63 (171.50-171.75; 2) | 1.20 | 1.00 |
| cmd1, 400, again | 7.30 (7.29-7.31; 2) | 7.39 (7.38-7.40; 2) | 7.59 (7.59-7.60; 2) | 1.01 | 1.04 |
| cmd1, 400, part | 24.46 (24.40-24.52; 2) | 27.44 (26.91-27.96; 2) | 24.86 (24.64-25.07; 2) | 1.12 | 1.02 |

### Rocky Linux 10

| handlers, files, operation | v1240 | r1 | r2 | r1 / v1240 | r2 / v1240 |
|---|---|---|---|---|---|
| cmd1, 10, planall | 0.52 (0.52-0.56; 3) | 0.56 (0.56-0.58; 3) | 0.56 (0.55-0.63; 3) | 1.06 | 1.06 |
| cmd1, 10, apply | 12.02 (11.63-12.56; 3) | 16.23 (14.41-18.55; 3) | 12.65 (12.32-12.79; 3) | 1.35 | 1.05 |
| cmd1, 10, again | 0.95 (0.94-1.00; 3) | 1.08 (1.02-1.09; 3) | 1.08 (1.06-1.08; 3) | 1.14 | 1.13 |
| cmd1, 10, plan | 0.78 (0.77-0.79; 3) | 0.80 (0.78-0.88; 3) | 0.82 (0.79-0.83; 3) | 1.03 | 1.06 |
| cmd1, 10, audit | 0.76 (0.76-0.77; 3) | 0.84 (0.78-0.88; 3) | 0.84 (0.80-0.85; 3) | 1.10 | 1.10 |
| cmd1, 10, part | 2.20 (2.18-2.29; 3) | 2.58 (2.43-3.15; 3) | 2.45 (2.37-2.79; 3) | 1.17 | 1.11 |
| none, 10, apply | 11.94 (11.94-11.95; 3) | 11.99 (11.85-12.08; 3) | 11.92 (11.83-12.24; 3) | 1.00 | 1.00 |
| none, 10, again | 0.94 (0.93-0.95; 3) | 1.07 (1.00-1.09; 3) | 1.02 (0.99-1.03; 3) | 1.15 | 1.08 |
| svc1, 10, apply | 12.02 (11.37-12.03; 3) | 14.00 (13.57-15.58; 3) | 12.26 (12.24-12.33; 3) | 1.16 | 1.02 |
| svc1, 10, part | 2.17 (2.13-2.23; 3) | 2.41 (2.39-2.44; 3) | 2.58 (2.45-2.64; 3) | 1.11 | 1.19 |
| svc3, 10, apply | 12.12 (12.05-12.18; 3) | 16.74 (16.56-16.79; 3) | 12.57 (12.53-12.73; 3) | 1.38 | 1.04 |
| svc3, 10, part | 2.41 (2.37-2.45; 3) | 3.03 (2.93-3.05; 3) | 2.89 (2.85-2.96; 3) | 1.26 | 1.20 |
| cmd1, 40, apply | 45.62 (44.96-46.76; 3) | 49.98 (49.27-59.67; 3) | 45.40 (44.63-45.65; 3) | 1.10 | 1.00 |
| cmd1, 40, again | 2.38 (2.30-2.43; 3) | 2.44 (2.37-2.46; 3) | 2.39 (2.35-2.42; 3) | 1.03 | 1.01 |
| cmd1, 40, part | 6.83 (6.79-7.24; 3) | 7.56 (7.26-7.82; 3) | 7.11 (7.03-7.12; 3) | 1.11 | 1.04 |

### Ubuntu 26.04

| handlers, files, operation | v1240 | r1 | r2 | r1 / v1240 | r2 / v1240 |
|---|---|---|---|---|---|
| cmd1, 10, planall | 0.34 (0.30-0.36; 3) | 0.36 (0.32-0.39; 3) | 0.34 (0.33-0.35; 3) | 1.05 | 0.98 |
| cmd1, 10, apply | 5.75 (5.30-5.76; 3) | 12.53 (8.89-16.98; 3) | 6.75 (6.08-6.83; 3) | 2.18 | 1.17 |
| cmd1, 10, again | 0.46 (0.45-0.51; 3) | 0.56 (0.52-0.58; 3) | 0.57 (0.55-0.76; 3) | 1.23 | 1.26 |
| cmd1, 10, plan | 0.42 (0.41-0.45; 3) | 0.48 (0.44-0.49; 3) | 0.45 (0.45-0.47; 3) | 1.15 | 1.07 |
| cmd1, 10, audit | 0.44 (0.41-0.47; 3) | 0.49 (0.43-0.75; 3) | 0.46 (0.44-0.48; 3) | 1.11 | 1.05 |
| cmd1, 10, part | 1.07 (0.96-1.18; 3) | 1.67 (1.55-1.79; 3) | 1.91 (1.47-3.05; 3) | 1.56 | 1.79 |
| none, 10, apply | 5.58 (5.38-5.60; 3) | 5.49 (5.37-5.69; 3) | 5.47 (5.42-5.54; 3) | 0.98 | 0.98 |
| none, 10, again | 0.48 (0.46-0.51; 3) | 0.52 (0.52-0.53; 3) | 0.53 (0.52-0.61; 3) | 1.08 | 1.08 |
| svc1, 10, apply | 5.53 (5.36-5.68; 3) | 11.98 (8.90-13.03; 3) | 6.08 (6.08-6.09; 3) | 2.17 | 1.10 |
| svc1, 10, part | 1.02 (1.01-1.03; 3) | 1.56 (1.47-2.26; 3) | 2.09 (1.90-2.64; 3) | 1.53 | 2.05 |
| svc3, 10, apply | 5.54 (5.43-5.54; 3) | 19.53 (14.66-21.62; 3) | 7.62 (6.65-8.44; 3) | 3.53 | 1.38 |
| svc3, 10, part | 1.12 (1.10-1.36; 3) | 2.89 (2.11-3.20; 3) | 2.51 (2.12-3.90; 3) | 2.58 | 2.24 |
| cmd1, 40, apply | 20.92 (20.75-20.92; 3) | 29.86 (29.47-29.95; 3) | 21.46 (21.06-21.71; 3) | 1.43 | 1.03 |
| cmd1, 40, again | 1.10 (1.10-1.37; 3) | 1.21 (1.18-1.21; 3) | 1.18 (1.18-1.42; 3) | 1.10 | 1.07 |
| cmd1, 40, part | 3.18 (3.08-3.21; 3) | 5.30 (4.26-5.42; 3) | 3.82 (3.71-4.51; 3) | 1.67 | 1.20 |

### The integrated state with track B's change (0ab5ed9f, `int`; it has R1's record, not R2's), 20 files, no handler

Rocky Linux 9:

| handlers, files, operation | r1 | int | int / r1 |
|---|---|---|---|
| none, 20, apply | 44.40 (43.38-46.71; 5) | 44.45 (44.16-47.55; 5) | 1.00 |
| none, 20, repl | 46.21 (44.74-49.05; 5) | 46.73 (46.43-48.55; 5) | 1.01 |

Ubuntu 24.04:

| handlers, files, operation | r1 | int | int / r1 |
|---|---|---|---|
| none, 20, apply | 8.72 (8.65-8.90; 5) | 8.82 (8.75-9.00; 5) | 1.01 |
| none, 20, repl | 9.05 (8.99-9.20; 5) | 9.29 (9.18-9.45; 5) | 1.03 |

Ubuntu 26.04 (job `a-u26`):

| handlers, files, operation | r1 | int | int / r1 |
|---|---|---|---|
| none, 20, apply | 9.54 (9.42-10.55; 5) | 10.12 (10.01-12.50; 5) | 1.06 |
| none, 20, repl | 9.95 (9.86-10.56; 5) | 10.59 (10.29-14.50; 5) | 1.06 |

Track B's `sync -d` before the rename costs 1 % (Rocky, within the spread), 3 % (Ubuntu 24.04) and 6 % (Ubuntu 26.04) when existing files are replaced, not the 14 to 17 % that a single run beside other jobs had shown.

## 4. Where the time goes

20 new files, one command handler, first apply, under `sudo` (counted with bpftrace and sudo's journal, job `a-dev`):

| | v1.24.0 | R1 | R2 |
|---|---|---|---|
| commands on the target | 948 | 1010 | 953 |
| `fsync` calls by `sync` | 0 | 101 | 6 |
| their time in total | 0 | 0.27-0.43 s | 0.006-0.02 s |

Single costs in ms, median (quiet job):

| | Rocky 9 (xfs, SELinux enforcing) | Ubuntu 24.04 (ext4) |
|---|---|---|
| SSH session with `true` | 41.4 | 5.5 |
| the same, account without `~/.bashrc` | 6.1 | 5.3 |
| SSH session with `sudo -n true` | 49.8 | 11.1 |
| the same, account without `~/.bashrc` | 14.7 | 11.2 |
| `sudo -n true` without SSH | 9.7 | 5.9 |
| record: write an entry / remove it, root file system | 12.9 / 11.3 | 10.7 / 8.6 |
| record on tmpfs (no disk) | 10.6 / 10.3 | 7.0 / 7.0 |
| record on ext4 / on xfs (write; both on a loop device) | 15.3 / 14.2 | 15.4 / 13.1 |
| `fsync` of a new file / of its directory | 1.1 / 0.6 | 1.8 / 1.4 |

The same on the newer systems: Rocky Linux 10, session with `sudo` 25.9, without `~/.bashrc` 12.7, record 13.5 / 11.8; Ubuntu 26.04, 10.5, 10.7, record 28.4 / 25.6.

- **The SSH command is the cost, not the disk.** On Rocky, `bash` reads `~/.bashrc` for a command over SSH as well; that leads to `/etc/bashrc` and `/etc/profile.d/*.sh`, which start about 25 processes. That is 35 of the 50 ms of a command with `sudo`. For the same 20 files 25,300 processes
  start on Rocky and 4,400 on Ubuntu. The rest of the difference is `sudo` itself.
- **File system:** the same record script takes the same time on ext4 and xfs on either OS. `sync` of a file and its directory costs 2 to 3 ms, so even R1's 500 `sync` for 100 files were 1 to 2 s; its other 300 commands were the larger part.
- **Ubuntu 26.04: `sync FILE` is a `sync` of the whole host.** Its `sync` is `uutils coreutils 0.10.0`. `strace` on the guest: `sync -- f` and `sync -- .` call `sync()`, `sync -d` calls `fdatasync()`, `sync -f` calls `syncfs()`. The public source says the same for 0.7.0 to 0.10.0; the main branch has a real `fsync` for files by now. GNU `sync`
  on the other systems calls `fsync()`. So each write of an entry waits for all data of the host that is not on disk yet, twice. With nothing else to write it took 6 to 26 ms, with 50 MB of another file waiting 0.53 to 0.96 s (five runs each; `sync -d` of the same file 0.21 to 0.43 s). A host that writes a lot will see more than the tables here.
  The promise holds: on Linux `sync()` returns after the data is written, and it covers the file and its directory. But it reports no write error, which `fsync` would.
- **Lock and look at the record:** two or three commands for each run, no matter how many files.
- **SELinux and verification** are inside the 47 commands for each file (track B's area); 24 of them are `getfattr` and `getfacl` of the parent directories.

**A real network** adds about three to four round trips for each command (open the channel, start the command, output and end), by reading the protocol steps in `src/executor.rs`, not measured: with 47 commands for each file and 10 ms of round trip about 1.4 to 1.9 s for each file, in every version. R2 saves
three commands for each changed file against R1 there as well.

### Without the start files

What a line at the top of `~/.bashrc` that ends a non-interactive shell at once saves was measured in the same jobs; numbers and advice are in the guide `/guides/ssh-speed/` of the documentation. In short, Rocky Linux 9, 20 new files: 45.6 s without it, 11.6 s with it; Rocky Linux 10 22.5 s and 10.0 s.

## 5. Beside Ansible

Same purpose and final state: N files with the same content and mode, one handler that runs once; the same loopback SSH, account and `sudo`. ansible-core of the distribution: 2.14.18 (Rocky Linux 9), 2.16.3 (Ubuntu 24.04), default settings, `gather_facts: false`. `loop`: one `copy` task with a loop;
`tasks`: one task for each file; each without and with pipelining. The connection sharing of Ansible was ended before every run, so each run opens its own.

What is not the same: Sinter checks the parent directories, owner, mode, access lists and labels before the change and reads everything again after it, holds a lock on the host, and records the owed handler durably (R2). Ansible's `copy` compares the checksum, writes and sets the mode; it keeps no lock and no record of
handlers across runs. Neither made a backup. Seconds, median (smallest-largest; runs).

### Rocky Linux 9

| tool | 10 files, first run | 10 files, second run | 100 files, first run | 100 files, second run |
|---|---|---|---|---|
| sinter-v1240 | 23.75 (23.74-23.83; 3) | 1.87 (1.80-1.88; 3) | - | - |
| sinter-r2 | 24.03 (23.87-24.46; 3) | 1.93 (1.90-2.01; 3) | 228.88 (224.56-233.21; 2) | 10.65 (10.34-10.96; 2) |
| ansible-loop | 9.35 (9.19-11.56; 3) | 7.86 (7.76-8.65; 3) | 78.82 (77.60-80.04; 2) | 69.48 (67.13-71.82; 2) |
| ansible-loop-pipelining | 6.79 (6.38-7.08; 3) | 5.69 (5.37-5.71; 3) | 57.65 (55.63-59.67; 2) | 48.80 (47.66-49.93; 2) |
| ansible-tasks | 9.26 (9.20-9.33; 3) | 7.92 (7.89-7.97; 3) | 77.75 (76.08-79.42; 2) | 68.56 (68.55-68.57; 2) |
| ansible-tasks-pipelining | 6.83 (6.83-7.07; 3) | 5.77 (5.77-5.83; 3) | 58.15 (57.27-59.04; 2) | 49.57 (48.92-50.22; 2) |

### Ubuntu 24.04

| tool | 10 files, first run | 10 files, second run | 100 files, first run | 100 files, second run |
|---|---|---|---|---|
| sinter-v1240 | 4.44 (4.43-4.56; 3) | 0.42 (0.41-0.42; 3) | - | - |
| sinter-r2 | 4.53 (4.50-4.54; 3) | 0.46 (0.45-0.68; 3) | 43.66 (43.44-43.89; 2) | 2.08 (2.07-2.10; 2) |
| ansible-loop | 4.92 (4.89-4.92; 3) | 4.61 (4.57-4.63; 3) | 39.55 (39.46-39.65; 2) | 38.37 (37.83-38.91; 2) |
| ansible-loop-pipelining | 4.44 (4.41-4.44; 3) | 4.22 (4.18-4.33; 3) | 34.96 (34.66-35.26; 2) | 33.86 (33.52-34.21; 2) |
| ansible-tasks | 5.06 (4.97-5.15; 3) | 4.72 (4.65-4.96; 3) | 40.08 (39.66-40.51; 2) | 39.09 (39.04-39.13; 2) |
| ansible-tasks-pipelining | 4.52 (4.35-4.58; 3) | 4.31 (4.29-5.38; 3) | 35.66 (35.60-35.73; 2) | 35.33 (34.94-35.71; 2) |

**What the numbers say, for these recipes on these guests only:** the first run is faster with Ansible, clearly on Rocky (100 files: about three to four times), slightly on Ubuntu (43.7 s against 35 to 40 s). A second run without a change is faster with Sinter (100 files: 10.7 s against 48 to 70 s on Rocky, 2.1 s against 34 to 39 s on Ubuntu).
Pipelining helps Ansible more on Rocky than on Ubuntu, for the same reason as in §4: fewer SSH commands. Two runs only for 100 files.

# Руководство пользователя witr.py

## Назначение

`witr.py` отвечает на практический эксплуатационный вопрос: почему запущен этот процесс, открыт этот порт, удерживается этот файл или существует этот контейнер? Утилита находит цель, по возможности определяет владеющий процесс, строит ancestry, дополняет результат runtime-метаданными и выводит ответ в человекочитаемом или машинном формате.

Инструмент полезен для incident response, системного администрирования, диагностики контейнеров и быстрых локальных проверок.

## Установка

Дополнительные Python-пакеты не требуются.

```bash
chmod +x witr.py
./witr.py --version
./witr.py --help
```

Для полного доступа к процессам других пользователей запускайте с повышенными правами:

```bash
sudo ./witr.py --port 5432
```

## Базовый сценарий

1. Начните с наблюдаемой сущности: имени процесса, PID, порта, пути к файлу или имени контейнера.
2. Запустите `witr.py` с подходящим параметром цели.
3. Посмотрите цепочку ancestry в блоке `Why It Exists`.
4. Проверьте `Source` и `Warnings`, чтобы понять, ожидаем ли процесс и есть ли подозрительные признаки.
5. Используйте `--verbose`, `--env`, `--json` или экран detail в TUI, если нужны дополнительные факты.

## Цели

### Имя процесса

```bash
./witr.py nginx
./witr.py node
```

По умолчанию используется поиск по подстроке. Если есть похожие процессы, используйте `--exact`.

```bash
./witr.py nginx --exact
```

### PID

```bash
./witr.py --pid 1234
```

Поиск по PID самый прямой и помогает избежать неоднозначности.

### Порт

```bash
./witr.py --port 5432
./witr.py --port 8080 --verbose
```

Утилита читает таблицы сокетов ядра и сопоставляет socket inode с файловыми дескрипторами процессов. Если сокет виден, но владелец процесса недоступен, повторите запуск через `sudo`.

### Файл

```bash
./witr.py --file /var/lib/dpkg/lock
```

Поиск по файлу сканирует открытые файловые дескрипторы и использует `lsof`, если он доступен. На этот режим сильно влияют права доступа.

### Контейнер

```bash
./witr.py --container redis
./witr.py --container nginx --exact
./witr.py --container web1 --verbose
./witr.py --container web --runtime incus --incus-remote prod --incus-project default
```

Поиск контейнеров использует доступные runtime CLI. Используйте `--runtime incus|lxd|lxc|docker|podman|cri`, чтобы ограничить поиск одной runtime-семьёй. Если host-visible процесс найден, открывается обычная карточка процесса. Если нет, выводятся метаданные контейнера и runtime-chain.

Для LXC/Incus `witr.py` читает списки и метаданные через `incus list <remote>: --project <name>`, `incus info`, `incus config show`, `incus snapshot list`, `lxc list`, `lxc info`, `lxc config show` и `lxc snapshot list`. Для legacy LXC поддержан host PID lookup через `lxc-info`. Если CLI не отдаёт PID, `witr.py` выполняет fallback-сканирование `/proc/<pid>/cgroup` для LXC/Incus payload paths. В выводе LXC/Incus показываются profiles, snapshots, storage pool, image fingerprint, published proxy devices и namespace-local listeners, если видим host PID/netns.

## Режимы вывода

### Обычный вывод

```bash
./witr.py postgres
```

Обычный вывод содержит цель, идентификацию процесса, командную строку, время запуска, ancestry, source, warnings и выбранный runtime-контекст.

### Короткий вывод

```bash
./witr.py sshd --short
```

Короткий вывод показывает компактную строку ancestry и удобен для shell-скриптов.

### Дерево

```bash
./witr.py postgres --tree
```

Tree-режим фокусируется на ancestry и дочерних процессах.

### Только предупреждения

```bash
./witr.py docker --warnings
```

Режим warnings-only показывает подозрительные условия: запуск от root, рискованные рабочие каталоги, подозрительных родителей, опасные capabilities или отсутствие container healthcheck.

### Только окружение

```bash
./witr.py --pid 1234 --env
```

Env-режим показывает переменные окружения целевого процесса. Доступ ограничивается правами Linux.

### JSON

```bash
./witr.py chrome --json
./witr.py --port 8080 --env --json
./witr.py --pid 1234 --risk --json
```

JSON предназначен для автоматизации и последующей обработки. При нескольких целях выводится JSON-массив.

### Graph Output

```bash
./witr.py --pid 1234 --dot
./witr.py nginx --plantuml
./witr.py --port 8080 --mermaid
./witr.py --pid 1234 --pid 5678 --dot
./witr.py --pid 1234 --dot --graph-depth 1 --graph-no-cgroups --graph-no-namespaces
./witr.py --pid 1234 --dot --graph-preset security
```

Graph output описывает ancestry процесса и runtime-контекст, который доступен для выбранной цели: source unit/runtime, container label, cgroup placement, namespace isolation и прямых потомков. DOT подходит для Graphviz, PlantUML - для архитектурных диаграмм, Mermaid - для Markdown-viewer с поддержкой flowchart. Несколько целей объединяются в один агрегированный граф.

Флаги настройки графа:

- `--graph-preset compact` показывает target и source без лишнего ancestry/runtime шума.
- `--graph-preset runtime` показывает короткий runtime-граф с parent, cgroup и namespace context.
- `--graph-preset security` показывает runtime context плюс отдельный risk/security node.
- `--graph-depth N` ограничивает глубину ancestry; `0` означает только целевой процесс, `1` добавляет родителя и так далее.
- `--graph-no-children` скрывает прямых потомков.
- `--graph-no-cgroups` скрывает cgroup nodes.
- `--graph-no-namespaces` скрывает namespace nodes.

### Output File

```bash
./witr.py --pid 1234 --json --output process.json
./witr.py --pid 1234 --plantuml --output process.puml
./witr.py --pid 1234 --pid 5678 --dot --output ancestry.dot
```

`--output <file>` записывает неинтерактивный stdout-вывод в UTF-8 файл. Для интерактивного TUI этот флаг намеренно запрещён.

### Risk

```bash
./witr.py --pid 1234 --risk
```

Режим risk выводит краткую оценку `low`, `medium` или `high`, score от 0 до 100 и причины. Оценка использует security context, capabilities, `NoNewPrivs`, seccomp, writable cwd/exe, изоляцию namespaces, cgroup OOM/pressure и существующие warnings.

Для подробного policy-aware разбора используйте `--explain-risk`:

```bash
./witr.py --pid 1234 --explain-risk
./witr.py --pid 1234 --explain-risk --policy witr-policy.example.json
```

Policy-файл имеет формат JSON. В `thresholds` можно настроить уровни риска и пороги runtime warnings: memory/PID usage ratios, PSI avg10, окно recent restart и размеры high I/O usage вроде `10GB`. В `allowlist` можно задавать известные services, processes, containers или warning text через shell-style wildcards. При совпадении allowlist настроенные категории, например `identity`, `baseline`, `filesystem` или `cgroup-limit`, показываются в detailed risk breakdown как suppressed, а не исчезают молча.

`denylist` добавляет жесткие policy findings для запрещенных services, processes, containers или warnings. `requirements` задает обязательные controls для matched targets, например `seccomp`, `no_new_privs`, `non_root`, `memory_limit`, `io_limit`, `pid_limit`, `apparmor` или `lsm`. Policy findings из denylist и requirements не подавляются allowlist.

### Подробный вывод

```bash
./witr.py mysql --verbose
```

Подробный режим добавляет ресурсы, timeline, расширенные systemd unit metadata, security context, изоляцию namespaces, путь и лимиты cgroup, PSI/OOM-счетчики, cgroup I/O limits/usage, счетчики I/O процесса, сводку файловых дескрипторов, детали сокета и дополнительные метаданные контейнера, если они доступны.

Секция `Timeline` показывает start time процесса и родителей, systemd activation/exec timestamps, container created/started time для container targets и предупреждения о недавних или частых рестартах.

Секция `Systemd` показывает состояние unit, тип, unit file, `ExecStart`, restart policy/count, identity unit, working directory, control group, trigger hints и короткую сводку `systemctl status`, если это доступно. Секция `Namespaces` сравнивает inode namespace с PID 1, видимым для `witr.py`. Секция `Cgroups` показывает версию cgroup, путь, controllers, runtime-подсказки, Kubernetes pod UID/QoS/container ID, systemd unit/slice/scope, CPU quota, использование и лимит памяти, использование и лимит PID, I/O-лимиты из `io.max`, I/O usage из `io.stat`/`blkio.*`, расшифрованные имена block devices из `/sys/dev/block`, `memory.events`, а также `memory.pressure`, `cpu.pressure` и `io.pressure`, когда эти данные доступны.

I/O warnings выводятся для explicit cgroup throttling, повышенной I/O pressure, container cgroups без explicit I/O throttle и высокого накопленного I/O usage без throttle limit.

## Несколько целей

Флаги можно повторять и смешивать разные типы целей:

```bash
./witr.py nginx node
./witr.py --pid 1234 --pid 5678
./witr.py --port 8080 --port 3000
./witr.py nginx --pid 1234 --port 8080
```

В обычном multi-target выводе результаты разделяются блоками. В JSON-режиме выводится массив.

## Руководство по TUI

Запуск TUI:

```bash
./witr.py
./witr.py --interactive
```

### Вкладка Processes

Список процессов показывает PID, пользователя, имя, CPU, память, время запуска и командную строку. Боковая панель показывает ancestry tree и команду выбранного процесса.

Полезные клавиши:

- `p`, `n`, `u`, `c`, `m`, `t` сортируют по PID, имени, пользователю, CPU, памяти или времени запуска.
- `Enter` открывает detail процесса.
- `/` фильтрует по PID, пользователю, имени или команде.

### Вкладка Ports

Список портов показывает порт, протокол, адрес, network namespace и состояние. Боковая панель показывает процесс, связанный с выбранным сокетом. Поиск портов учитывает namespaces: `witr.py` сканирует host sockets и таблицы `/proc/<pid>/net`, поэтому container-local listeners видны при наличии прав.

Полезные клавиши:

- `p`, `t`, `h`, `n`, `s` сортируют по порту, протоколу, host/address, network namespace или состоянию.
- `a` переключает режимы `LISTEN` и `ALL`.
- `Enter` открывает detail владеющего процесса, если он доступен.

### Runtime Detail Tab

В detail любого процесса нажмите `2` или `Tab`, чтобы открыть вкладку Runtime. В ней собраны systemd metadata, изоляция namespaces, размещение в cgroup, security flags, лимиты файлов/потоков и данные cgroup pressure/OOM/I/O. `1` или повторный `Tab` возвращает обычную карточку процесса.

### Вкладка Containers

Список контейнеров показывает ID, имя, runtime, image, status, ports и command.

Полезные клавиши:

- `i`, `n`, `r`, `g`, `s` сортируют по ID, имени, runtime, image или status.
- `Enter` открывает host-visible workload process, если его можно определить; иначе открывается container-only detail с вкладками runtime, ports и config.
- `/` фильтрует метаданные контейнеров.

### Вкладка Locks

Список блокировок показывает PID, процесс, тип блокировки, режим и путь.

Полезные клавиши:

- `p`, `n`, `t`, `m` сортируют по PID, процессу, типу или режиму.
- `a` переключает locked files и all open files.
- `Enter` открывает detail владельца блокировки.

### Вкладка Cgroups

Список cgroups показывает PID, пользователя, процесс, найденный runtime, systemd unit/slice/scope, использование и лимиты memory/PID, pressure summary, I/O summary, Kubernetes QoS class и основной cgroup path.

Полезные клавиши:

- `p`, `n`, `r`, `u`, `s`, `m`, `o`, `q` сортируют по PID, процессу, runtime, unit, slice, памяти, I/O или QoS class.
- `/` фильтрует по PID, процессу, runtime, unit, slice, scope, path, pod UID или QoS class.
- `Enter` открывает detail выбранного PID.

### Вкладка Namespaces

Список namespaces показывает PID, пользователя, процесс, количество/list изолированных namespaces, PID namespace mapping и состояния net/mount/user namespace с inode.

Полезные клавиши:

- `p`, `n`, `i`, `c`, `e` сортируют по PID, процессу, списку изолированных namespaces, количеству изолированных namespaces или network namespace.
- `/` фильтрует по PID, процессу, isolated namespace, PID map или namespace inode.
- `Enter` открывает detail выбранного PID.

### Экран Detail

Экран detail содержит отдельные вкладки `Process`, `Runtime`, `Env` и `FDs`. Runtime объединяет risk, systemd metadata, security context, namespaces, cgroups, limits и pressure/OOM/I/O. FDs показывает файловые дескрипторы, сокеты, открытые файлы, locks и watched directories.

Полезные клавиши:

- `1`-`6` или `Tab` переключают основные вкладки в списке.
- `1`-`4` или `Tab` переключают detail-вкладки.
- `Up/Down` или `j/k` прокручивают экран.
- `PageUp/PageDown` прокручивают постранично.
- `r` обновляет данные detail.
- `?` открывает или закрывает help overlay.
- `Esc` или `q` возвращает к списку.

## Как читать результат

### Target

Исходная цель, которую указал пользователь.

### Process

Найденный процесс, владеющий целью.

### Why It Exists

Цепочка ancestry от init/parent-процесса до цели. Это основное объяснение.

### Source

Best-effort классификация источника запуска: systemd, container runtime, cron, SSH, shell, supervisor или unknown. Для systemd units verbose и Runtime views показывают расширенные unit metadata из `systemctl show` и краткую сводку статуса.

### Warnings

Предупреждения являются эвристическими сигналами. Они не всегда означают компрометацию, но требуют проверки.

## Устранение проблем

### Процесс не найден

Проверьте написание, используйте `--exact` или запросите процесс по PID/порту. Для файлов и портов повторите запуск через `sudo`.

### Найдено несколько процессов

Используйте `--pid` с точным PID из списка совпадений.

### Пустое окружение

Linux ограничивает чтение `/proc/<pid>/environ`. Запустите утилиту от root или от владельца процесса.

### Нет detail для контейнера

Runtime может не отдавать host PID, либо контейнер работает в другом namespace или VM. Используйте `--container <name> --verbose`, чтобы посмотреть метаданные. Для LXC/Incus проверьте, что пользователь может выполнить `incus info <remote>:<name> --project <project>` или `lxc-info -n <name>`.

### В TUI сломаны рамки

Используйте UTF-8 locale и терминал с поддержкой символов псевдографики.

### Namespace или cgroup данные выглядят неожиданно

Помните, что `witr.py` показывает картину, видимую из собственного контекста запуска. Если утилита запущена внутри контейнера, SSH sandbox или ограниченного namespace, сравнение host namespace и cgroup paths будут относиться к этому окружению.

## Замечания по безопасности

`witr.py` - диагностический инструмент, ориентированный на чтение. Он читает метаданные процессов, таблицы сокетов, файловые дескрипторы, переменные окружения и вывод optional runtime CLI. Он не завершает, не приостанавливает и не изменяет процессы.

## Диаграммы

Архитектурные диаграммы находятся в `diagramms/` в формате PlantUML. Английские диаграммы имеют базовые имена файлов, русские копии используют суффикс `-ru`.

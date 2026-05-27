# witr.py

`witr.py` объясняет, почему запущен процесс, открыт порт, удерживается файл или существует контейнер: утилита находит целевой процесс и показывает его цепочку происхождения. Это порт Go-реализации из `witr-go` на Python 3.8 с максимально близким CLI и терминальным интерфейсом.

Реализация использует только стандартную библиотеку Python. На Linux основные данные читаются напрямую из `/proc`; внешние утилиты используются только при наличии в системе, например `docker`, `podman`, `nerdctl`, `crictl`, `systemctl` или `lsof`.

## Возможности

- Поиск процесса по имени, PID, прослушиваемому порту, открытому файлу или имени контейнера.
- Показ цепочки ancestry и вероятного источника запуска процесса.
- Определение типичных источников: systemd, контейнеры, cron, shell, SSH-сессии, supervisor-процессы, включая расширенные metadata systemd unit при наличии `systemctl`.
- Вывод предупреждений о подозрительном или рискованном окружении.
- Краткая оценка `--risk` и подробная `--explain-risk` по security, namespace и cgroup-сигналам, с опциональными JSON policy thresholds, allowlists, denylists и required controls.
- Показ переменных окружения, ресурсов процесса, namespaces, cgroups, cgroup PSI/OOM-счетчиков, cgroup I/O limits/usage с именами block devices, файловых дескрипторов, состояния сокета и открытых файлов.
- Поиск портов в host network namespace и process-local namespaces через чтение `/proc/<pid>/net`.
- Извлечение Kubernetes pod UID, QoS class и container ID из kubepods cgroup paths.
- Показ timeline: start time процесса и родителей, systemd activation time, container created/started time и предупреждения о рестартах.
- Несколько форматов вывода: обычный текст, короткая строка ancestry, дерево, только предупреждения или JSON.
- Интерактивный curses TUI с вкладками процессов, портов, контейнеров, блокировок, cgroups и namespaces.

## Требования

- Python 3.8 или новее.
- Linux для полной функциональности.
- Доступ на чтение к `/proc`.
- Необязательные утилиты для расширенных данных: `docker`, `podman`, `nerdctl`, `crictl`, `incus`, `lxc`, `lxc-info`, `systemctl`, `lsof`.
- Incus/LXD projects и remotes поддерживаются через `--incus-project` и `--incus-remote`; поиск контейнеров можно ограничить через `--runtime`.
- Для процессов, файловых дескрипторов, переменных окружения или сокетов других пользователей может потребоваться `sudo`.

## Быстрый старт

```bash
chmod +x witr.py
./witr.py -h
./witr.py nginx
./witr.py --pid 1234
./witr.py --port 5432
./witr.py --container redis
```

Запуск без аргументов открывает интерактивный TUI, если stdin/stdout подключены к терминалу:

```bash
./witr.py
```

## Примеры CLI

```bash
# Проверить процесс по имени
./witr.py nginx

# Найти процесс по PID
./witr.py --pid 1234

# Найти процесс, слушающий порт
./witr.py --port 5432

# Найти процесс, удерживающий файл
./witr.py --file /var/lib/dpkg/lock

# Проверить контейнер по имени
./witr.py --container redis

# Использовать точное совпадение имени
./witr.py bun --exact

# Показать ancestry деревом
./witr.py postgres --tree

# Показать только предупреждения
./witr.py docker --warnings

# Показать краткую оценку риска
./witr.py --pid 1234 --risk

# Подробно объяснить risk с policy-файлом
./witr.py --pid 1234 --explain-risk --policy witr-policy.example.json

# Показать только переменные окружения
./witr.py node --env

# Вывести JSON
./witr.py chrome --json

# Вывести граф
./witr.py --pid 1234 --dot
./witr.py nginx --plantuml
./witr.py --port 8080 --mermaid
./witr.py --pid 1234 --dot --graph-depth 1 --graph-no-namespaces
./witr.py --pid 1234 --dot --graph-preset security

# Записать любой неинтерактивный вывод в файл
./witr.py --pid 1234 --plantuml --output process.puml

# Смешанные и повторяемые цели
./witr.py nginx --pid 1234 --port 8080
./witr.py --port 8080 --port 3000
```

## TUI

TUI запускается командами `./witr.py` или `./witr.py --interactive`.

Основные вкладки:

- `1. Processes` - процессы и панель ancestry.
- `2. Ports` - открытые сетевые сокеты и связанные процессы.
- `3. Containers` - контейнеры, найденные через доступные runtime CLI.
- `4. Locks` - файловые блокировки и, при включении, открытые файлы.
- `5. Cgroups` - размещение процессов в cgroup, runtime hints, лимиты, I/O и краткая сводка pressure/OOM.
- `6. Namespaces` - изоляция namespaces, inode namespace и PID mapping.

Основные клавиши:

- `1`-`6` переключают основные вкладки.
- `Up/Down` или `j/k` перемещают курсор.
- `Enter` открывает детальную карточку, если процесс виден на хосте.
- В detail процесса `1`-`4` или `Tab` переключают вкладки Process, Runtime, Env и FDs.
- `/` выполняет поиск в текущей вкладке.
- `?` открывает help overlay.
- `a` переключает режим all/listen ports или locks/open files на поддерживаемых вкладках.
- `r` обновляет данные.
- `Esc` или `q` закрывает список или возвращает из карточки.

## Коды выхода

- `0` - успешное выполнение.
- `1` - найдены предупреждения или произошла внутренняя ошибка.
- `2` - цель не найдена.
- `3` - проблема с правами доступа.
- `4` - некорректный ввод.

## Файлы проекта

- `witr.py` - полная Python-реализация.
- `README.md` - обзор на английском языке.
- `README-ru.md` - обзор на русском языке.
- `UserGuide.md` - руководство пользователя на английском языке.
- `UserGuide-ru.md` - руководство пользователя на русском языке.
- `diagramms/` - архитектурные диаграммы PlantUML.
- `witr-policy.example.json` - пример risk policy с thresholds и allowlists.
- `witr-go/` - исходная Go-реализация, использованная как функциональный эталон.

## Ограничения

- Полнота данных зависит от видимости Linux `/proc` и прав процесса.
- Детали процесса контейнера могут быть недоступны, если runtime работает в другом namespace или VM.
- Поддержка LXC/Incus использует `incus list <remote>: --project <name>`, `incus info`, `incus config show`, `incus snapshot list`, `lxc list`, `lxc info`, `lxc config show`, `lxc snapshot list`, `lxc-info` и best-effort сканирование `/proc` cgroup для mapping name -> host PID. Показываются profiles, snapshots, storage pool, image fingerprint и namespace-local listeners, если они видимы.
- Изоляция namespace сравнивается с PID 1, видимым самой утилите; он тоже может находиться внутри контейнера или sandbox.
- Лимиты cgroup, `io.max`, `io.stat`, `memory.events` и PSI-файлы читаются напрямую из `/sys/fs/cgroup`; недоступные controllers пропускаются. Block devices разрешаются через `/sys/dev/block`, если это доступно.
- Некоторые переменные окружения и файловые дескрипторы доступны только root или владельцу процесса.
- Для TUI нужен терминал с поддержкой curses и UTF-8 locale для символов псевдографики.

## Автор

**Tarasov Dmitry**
- Email: dtarasov7@gmail.com

## Атрибуция
Части этого кода были сгенерированы с помощью ассистента

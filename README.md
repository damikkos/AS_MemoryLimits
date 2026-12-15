<h1 align="center">AS_MemoryLimits</h1>
<p align="center"><strong>Настраиваемые лимиты памяти скриптов DayZ Server</strong></p>

<p align="center">
  <img alt="Версия v4.2.0" src="https://img.shields.io/badge/версия-v4.2.0-4c1?style=for-the-badge">
  <img alt="Windows x64" src="https://img.shields.io/badge/Windows-x64-0078D4?style=for-the-badge">
  <img alt="GRAFT ABI 7" src="https://img.shields.io/badge/GRAFT-ABI%207%20%2F%20layout%202-F07533?style=for-the-badge">
  <a href="LICENSE"><img alt="GPL-3.0-or-later" src="https://img.shields.io/badge/лицензия-GPL--3.0--or--later-007EC6?style=for-the-badge"></a>
</p>

<p align="center">
  <a href="#установка">Установка</a> ·
  <a href="#настройки">Настройки</a> ·
  <a href="#сборка-из-исходников">Сборка</a> ·
  <a href="CHANGELOG.md">Изменения</a>
</p>

## О плагине

**AS_MemoryLimits** — серверный C++ плагин для [KR_GRAFTED](https://github.com/KRdayzmodding/KR_GRAFTED). Он увеличивает шесть лимитов памяти скриптов и буфер препроцессора, в котором движок хранит имена из `#define`. При каждом запуске плагин находит места записи через `graft::scan`. Сдвиг адресов внутри EXE не требует новой сборки. Изменения кода и исходных лимитов могут потребовать обновления сигнатур. Проверено на DayZ Server **1.30.164446.90**. Значения задаются в `MemoryLimits.ini`. Изменения применяются в памяти процесса. Серверный EXE на диске остаётся исходным.

## Установка

1. Остановите сервер. Установите `hid.dll` из [GRAFT 0.6.1 для Windows x64](https://github.com/KRdayzmodding/KR_GRAFTED/releases/tag/v0.6.1). Отключите другие патчи этих лимитов.
2. При первой установке скачайте [архив для Windows x64](https://github.com/damikkos/AS_MemoryLimits/releases/download/v4.2.0/AS_MemoryLimits-v4.2.0-win-x64.zip) и скопируйте папку `grafted` в корень сервера. Для обновления замените только [AS_MemoryLimits.grafted.dll](https://github.com/damikkos/AS_MemoryLimits/releases/download/v4.2.0/AS_MemoryLimits.grafted.dll) в папке `grafted`, чтобы сохранить настройки `MemoryLimits.ini`.
3. После запуска проверьте журнал GRAFT и отчёт сервера.

```text
DayZServer/
├── DayZServer_x64.exe
├── hid.dll                              # загрузчик GRAFT
└── grafted/
    ├── AS_MemoryLimits.grafted.dll
    └── MemoryLimits.ini
```

## Настройки

Значения задаются в секции `[MemoryLimits]`. Единицы — MiB, у `DefinesKB` — KiB. Принимаются целые числа от исходного лимита до 1024. Шесть параметров `...MB` обязательны. Если `DefinesKB` в файле нет, берётся значение из таблицы. После изменения файла перезапустите сервер.

| Параметр | Исходный лимит | Значение в комплекте |
| --- | ---: | ---: |
| `GameMB` | 32 | 64 |
| `WorldMB` | 32 | 64 |
| `MissionMB` | 32 | 64 |
| `GameLibMB` | 2 | 16 |
| `InitScriptMB` | 1 | 8 |
| `EngineMB` | 8 | 32 |
| `DefinesKB` | 8 | 64 |

`DefinesKB` — буфер препроцессора Enforce Script. В нём лежат ключевые слова языка (около 2,7 KiB) и каждое уникальное имя из `#define` в скриптах всех модов. Оставшихся 5,5 KiB хватает примерно на 80–110 имён, а границу буфера движок не проверяет. Дефайны из `defines[]` в `config.cpp` сюда не попадают: их имена хранятся в буфере `EngineMB`.

Это размеры отдельных буферов, а не общий лимит оперативной памяти сервера. Если INI отсутствует, плагин создаёт его со значениями из таблицы.

## Совместимость и проверка загрузки

Плагин подписывается на `graft::on<graft::loaded>`. Сначала он проверяет точку входа, границы секций PE и все семь инструкций. Для GameLib, Game, World и Mission сверяются полные имена проектов `.sproj` и общий адрес вызываемой функции. Для Engine проверяются строка `Enfusion game engine` и вызов проверки контекста. Для препроцессора чтение и установка флага должны ссылаться на одну переменную. При несовпадении, неоднозначности или чужой правке плагин прекращает установку до записи и сообщает причину в журнале.

Проверяйте в одном файле `graft_*.log` все три сообщения. Время удержания меняется от запуска к запуску.

```text
[AS_MemoryLimits] startup state before patch: Engine context absent, preprocessor not started
[AS_MemoryLimits] all limits applied; EXE on disk unchanged
exe entry held 235 ms: plugins loaded before the engine
```

В `script_*.log` или RPT строки `Module: … static memory` показывают фактические размеры GameLib, Game, World и Mission. В журнале GRAFT есть отдельная строка для каждой записи. Одна только регистрация DLL или наличие `GRAFTED_AS_MemoryLimits` успеха не подтверждает.

GRAFT 0.6.1 удерживает главный поток на точке входа до 30 секунд. В ABI 7 нет признака, подтверждающего удержание на всё время записи. Плагин отказывается от поздней установки, если процессу уже 25 секунд, контекст Engine существует или началась инициализация препроцессора. Уже созданные буферы он не меняет. При `exe entry not held`, `install still running`, `FAILED` или `CRITICAL` проверьте причину перед эксплуатацией. При критической ошибке записи состояние памяти может быть неопределённым. Остановите сервер и восстановите проверенную пару DLL.

## Сборка из исходников

Потребуются CMake 3.30+, Ninja, `clang-cl`, окружение Visual Studio для x64 с Windows SDK и исходники [GRAFT v0.6.1](https://github.com/KRdayzmodding/KR_GRAFTED/tree/v0.6.1).

Выполните из корня этого репозитория, подставив путь к GRAFT:

```powershell
cmake -S . -B build/release -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl "-DGRAFT_SOURCE_DIR=C:/src/KR_GRAFTED"
cmake --build build/release --target as_memory_limits
```

DLL и INI появятся в `build/release/out/graft/grafted`. Для проверки совместимости добавьте при настройке `"-DDAYZ_SERVER_EXE=<путь-к-DayZServer_x64.exe>"` и соберите цель `as_memory_limits_checks`. Проверка использует `SEC_IMAGE_NO_EXECUTE` и копирует образ EXE в отдельную область памяти для проверки поиска, отказов, записи и отката. Файл остаётся неизменным. Без пути к EXE проверяется только INI.

## Лицензия

Исходники AS_MemoryLimits распространяются по [GPL-3.0-or-later](LICENSE). Информация о GRAFT и его лицензии приведена в [THIRD_PARTY.md](THIRD_PARTY.md).

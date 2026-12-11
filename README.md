<h1 align="center">AS_MemoryLimits</h1>
<p align="center"><strong>Настраиваемые лимиты памяти скриптов DayZ</strong></p>

<p align="center">
  <img alt="Релиз v5.0.0" src="https://img.shields.io/badge/релиз-v5.0.0-4c1?style=for-the-badge">
  <img alt="Windows x64" src="https://img.shields.io/badge/Windows-x64-0078D4?style=for-the-badge">
  <img alt="GRAFT 0.6.1" src="https://img.shields.io/badge/GRAFT-0.6.1-F07533?style=for-the-badge">
  <a href="LICENSE"><img alt="GPL-3.0-or-later" src="https://img.shields.io/badge/лицензия-GPL--3.0--or--later-007EC6?style=for-the-badge"></a>
</p>

<p align="center">
  <a href="#установка">Установка</a> ·
  <a href="#настройки">Настройки</a> ·
  <a href="#сборка-из-исходников">Сборка</a> ·
  <a href="CHANGELOG.md">Изменения</a>
</p>

## О плагине

**AS_MemoryLimits** — C++ плагин для [KR_GRAFTED](https://github.com/KRdayzmodding/KR_GRAFTED). Он увеличивает шесть лимитов памяти скриптов и буфер препроцессора, в котором движок хранит имена из `#define`. Значения задаются в `MemoryLimits.ini`. Изменения применяются в памяти процесса; EXE на диске остаётся исходным.

Места лимитов плагин ищет сигнатурой в загруженном EXE, поэтому не привязан к одной сборке: работает на `DayZServer_x64.exe`, `DayZDiag_x64.exe` (сервер и клиент) и `DayZ_x64.exe` без BattlEye. Исходное значение лимита входит в сигнатуру: в незнакомой сборке или уже изменённом месте плагин ничего не пишет и называет причину в журнале. Каждый лимит применяется отдельно — неудача одного не мешает остальным.

## Установка

1. Остановите сервер. Убедитесь, что [GRAFT](https://github.com/KRdayzmodding/KR_GRAFTED) **0.6.1 или новее** уже установлен и другие патчи этих лимитов отключены.
2. Скачайте `AS_MemoryLimits-v5.0.0-win-x64.zip` в разделе **Releases**. В ZIP находится каталог `grafted` с DLL и INI.
3. Скопируйте `grafted` из архива в корень сервера. При обновлении сохраните свой `MemoryLimits.ini`, если уже настроили его.
4. Запустите сервер и проверьте журнал GRAFT.

```text
DayZServer/
├── DayZServer_x64.exe
├── hid.dll                              # загрузчик GRAFT
└── grafted/
    ├── AS_MemoryLimits.grafted.dll
    └── MemoryLimits.ini
```

## Настройки

Значения задаются в секции `[MemoryLimits]`. Единицы — MiB, у `DefinesKB` — KiB. Принимаются целые числа от исходного лимита до 1024. Если параметра в файле нет, берётся значение из таблицы; неверное значение отключает только этот параметр. После изменения файла перезапустите сервер.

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

`EngineMB` — общая таблица строк движка: имена и литералы скриптов всех модулей. Движок создаёт её один раз при старте и не проверяет её конец: когда скриптов слишком много, процесс падает. Плагин меняет размер до создания таблицы — для этого нужен GRAFT 0.6.1, его `hid.dll` держит точку входа EXE, пока загружаются плагины. С более старым GRAFT `EngineMB` не применяется, в журнале — причина.

Это размеры отдельных буферов, а не общий лимит оперативной памяти сервера. Если INI отсутствует, плагин создаёт его со значениями из таблицы.

## Проверка загрузки

Ищите в журнале GRAFT строку:

```text
[AS_MemoryLimits] 7 of 7 limits applied; EXE on disk unchanged
```

Предыдущие строки показывают старые и новые размеры. Лимит, который не применился, назван строкой `... not applied:` с причиной: место не найдено в этой сборке EXE, неверное значение в INI или конфликт с другим патчем; `EngineMB` — ещё и GRAFT старше 0.6.1.

## Сборка из исходников

Потребуются CMake 3.30+, Ninja, `clang-cl` и окружение Visual Studio для x64 с Windows SDK.

Выполните из корня этого репозитория, подставив путь к GRAFT:

```powershell
cmake -S . -B build/release -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl "-DGRAFT_SOURCE_DIR=C:/src/KR_GRAFTED"
cmake --build build/release --target as_memory_limits as_memory_limits_checks
```

Нужны исходники GRAFT 0.6.1 или новее. DLL и INI появятся в `build/release/out/graft/grafted`; `as_memory_limits_checks` прогоняет самопроверку без игры. Проверить новую сборку игры можно без запуска: `build/release/out/tests/as_memory_limits/as_memory_limits_selftest.exe <путь-к-EXE> ...` — для каждого лимита печатает адрес места или `MISS` и завершается с кодом 1, если чего-то нет.

## Лицензия

Исходники AS_MemoryLimits распространяются по [GPL-3.0-or-later](LICENSE). Информация о GRAFT и его лицензии приведена в [THIRD_PARTY.md](THIRD_PARTY.md).

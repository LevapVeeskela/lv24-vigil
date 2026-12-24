![Vigil — аудит безопасности на вашей модели](.github/assets/banner.svg)

# Vigil

[![release](https://img.shields.io/github/v/release/LevapVeeskela/lv24-vigil?color=0b6b5f&logo=github)](https://github.com/LevapVeeskela/lv24-vigil/releases)
[![npm](https://img.shields.io/npm/v/lv24-vigil?label=npm&color=cb3837&logo=npm)](https://www.npmjs.com/package/lv24-vigil)
[![PyPI](https://img.shields.io/pypi/v/lv24-vigil?label=PyPI&color=3775A9&logo=pypi&logoColor=white)](https://pypi.org/project/lv24-vigil/)
[![downloads](https://img.shields.io/npm/dm/lv24-vigil?color=cb3837)](https://www.npmjs.com/package/lv24-vigil)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub_Marketplace-Vigil-6C5CE7?logo=github)](https://github.com/marketplace/actions/vigil-security-scan)
[![CI](https://github.com/LevapVeeskela/lv24-vigil/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LevapVeeskela/lv24-vigil/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/LevapVeeskela/lv24-vigil/badge)](https://securityscorecards.dev/viewer/?uri=github.com/LevapVeeskela/lv24-vigil)
[![license](https://img.shields.io/badge/license-Apache--2.0-2ea44f)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![MCP](https://img.shields.io/badge/MCP-stdio-6C5CE7)](docs/mcp.md)
[![OpenCode Go](https://img.shields.io/badge/OpenCode_Go-supported-6C5CE7)](docs/providers.md)
[![pre-commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit)](https://pre-commit.com)
[![Go Reference](https://pkg.go.dev/badge/github.com/levapveeskela/lv24-vigil.svg)](https://pkg.go.dev/github.com/levapveeskela/lv24-vigil)

**Документация:** [English](README.md) · Русский · [docs/](docs/) · [llms.txt](llms.txt)

> **Ваш код. Ваша модель. Ваши находки.** Vigil прогоняет 263 детерминированных
> правила по репозиторию, а затем — только если вы попросите — отправляет
> минимальный контекст в модель, за которую вы уже платите: триаж находок,
> разбор рискованного кода, предложения исправлений и модель угроз. Один
> статический бинарник на Go, один MCP-сервер, без аккаунта, телеметрии и Docker
> для обычного сканирования.

| 🚀 Старт | 🧠 Использование | 🛠 Эксплуатация |
| --- | --- | --- |
| [Установка](#установка) · [Посмотрите, как это работает](#посмотрите-как-это-работает) · [Быстрый старт](#быстрый-старт-за-60-секунд) · [Как это устроено](#как-это-устроено) | [Настройка MCP](#настройка-mcp) · [Для ИИ-агентов](#для-ии-агентов) · [Провайдеры](#провайдеры) · [Правила](#правила) · [Конфигурация](#конфигурация) | [CI и SARIF](#ci-sarif-и-precheck) · [Безопасность](#безопасность) · [Диагностика](#диагностика) · [Документация](#документация) |

> **Статус: 0.11.0.** 0.11 делает MCP-контракт явным: режимы read-only и
> offline, адресация по `path`+`line` с typed-ошибками, ограниченный вывод,
> паритет baseline и привязка фикса к проверенному diff. Детерминированный
> скан по-прежнему не требует модели; вывод модели носит рекомендательный
> характер, и Vigil не заменяет пентест. Любая находка — это повод проверить,
> а не готовый приговор ([changelog](CHANGELOG.md)).

## Посмотрите, как это работает

Python-файл на девять строк с SQL-запросом, собранным строкой, и MD5 для пароля:

```text
$ vigil scan . --no-llm

vigil scan · .
  mode      standard
  model     deterministic rules only
  files     1 scanned, 0 skipped
  duration  2ms
  findings  2 high
  report    stdout

  HIGH     app.py:6  VGL-INJ-014 — SQL query built with Python string formatting
  HIGH     app.py:9  VGL-CRY-001 — Weak hash algorithm used for passwords or signatures
```

Без ключа, сети и Docker. Добавьте модель — и те же находки получат триаж,
контекст и предложенный diff:

```bash
export OPENAI_API_KEY=sk-...
vigil scan .
vigil fix VGL-XXXXXXXXXX          # показать unified diff
vigil fix VGL-XXXXXXXXXX --apply  # записать в рабочее дерево, без коммита
```

## Почему Vigil

- **Ваша модель, ваши ключи.** OpenAI, Anthropic, Gemini, OpenRouter, Groq,
  DeepSeek, Mistral, xAI, OpenCode Go, Ollama, LM Studio, локальный CLI или любой
  OpenAI-совместимый endpoint. Без прокси, аккаунта Vigil и телеметрии.
- **Сначала детерминизм.** Все 263 правила отрабатывают до вызова модели. Сбой
  провайдера не спрячет захардкоженный секрет, shell-инъекцию или отключённую
  проверку JWT.
- **Встраивается в агента, которым вы уже пользуетесь.** Один stdio MCP-сервер
  для OpenCode, Claude Code, Codex и Cursor. Агент может сканировать, объяснять,
  чинить и перепроверять, не выходя из диалога.
- **По умолчанию только чтение.** Сканирование не меняет исходники; оно пишет
  только свою историю в `.vigil/scans` или пользовательский кэш. `vigil fix
  --apply` записывает проверенный unified diff и никогда не коммитит. Секреты
  маскируются.
- **Маленький и переносимый.** Один статический бинарник на Go, стандартная
  библиотека плюс `gopkg.in/yaml.v3`, без CGO и без Docker для обычного скана.
- **Дружит с CI.** Markdown, JSON, SARIF и HTML. `--fail-on high` завершает
  процесс с кодом `2`, чтобы pull request мог остановиться на реальной находке.

## Что вы получаете

| | Возможность | Что делает |
| --- | --- | --- |
| 🔍 | **263 детерминированных правила** | Секреты, инъекции, криптография, auth, web, config/IaC, CI, зависимости, конфигурация MCP и anti-RE hardening — без модели |
| 🧠 | **LLM-триаж** | Ранжирует и фильтрует находки вашей моделью; детерминированная severity остаётся видимой |
| 🧪 | **Глубокий разбор** | Читает ограниченные окна рискованных файлов и добавляет находки `VGL-AI-001` |
| 🛠 | **Diff для фикса** | Готовит проверенный unified diff; `--apply` пишет только рабочее дерево |
| 🗺 | **Модель угроз** | Генерирует STRIDE-модель в Markdown |
| 🔌 | **MCP-сервер** | 14 инструментов, 4 ресурса и 5 промптов по stdio |
| 📊 | **Отчёты** | Markdown, JSON, SARIF 2.1.0, JUnit (только `report`) и самодостаточный HTML |
| 🧾 | **Baseline** | Подавляет принятые находки, чтобы гейт падал только на новых; у записи могут быть тикет, область пути и срок действия |
| 🧰 | **Провайдер `command`** | Переиспользует уже авторизованный локальный CLI без хранения API-ключа |
| 🛡 | **Проверка зависимостей** | Читает lockfile и запрашивает `api.osv.dev` по известным публичным advisory (сеть opt-in); `vigil_dependencies` |
| 🧩 | **Аудит конфигурации MCP** | Правила `VGL-MCP`: незапиненные пакеты серверов, литеральные секреты, cleartext-endpoint, отключённый TLS и опасные mount; CLI и `vigil_mcp_audit` |
| 📦 | **SBOM** | CycloneDX 1.6 или SPDX 2.3 JSON из манифестов и lockfile, которые Vigil уже читает; офлайн |
| 🔒 | **Anti-RE hardening** | Ищет отсутствующую защиту релиза и поверхности, которые читает reverse-engineering-инструмент (REA): symbols/DWARF, Electron fuses, JS minify, WebView, Hermes, iOS testability, а также debug-подпись, debuggable, backup/cleartext, inspector и production source maps; `--platform` сужает проверку |
| 🚦 | **CI-гейт** | `--fail-on`, код выхода `2`, загрузка SARIF и `vigil precheck` |

## Как это устроено

```text
 ваш репозиторий
      |   обход дерева: списки исключений, лимит файла 2 MiB, определение
      |   бинарников; symlink-и и файлы с hardlink-ами пропускаются
      v
 263 детерминированных правила ----> находки: правило, severity, CWE, OWASP,
      |                              замаскированное evidence, стабильные ID
      |                              и fingerprint
      |
      |   inline vigil:ignore и baseline переносят принятые находки
      |   в "suppressed"; ничего не удаляется
      v
 опционально, на вашей модели ----> триаж, deep review, diff исправления,
      |                             модель угроз
      v
 Markdown . JSON . SARIF . JUnit . HTML   код выхода 0 / 1 / 2
 один и тот же движок за CLI и 14 MCP-инструментами
```

- **Первому шагу сеть не нужна.** Правила только читают файлы: код не
  выполняется, ничего не отправляется, и отсутствие модели ничего не меняет.
- **Модель — дополнение, а не детектор.** Когда она настроена, Vigil отправляет
  ограниченный контекст на выбранный вами endpoint и проверяет ответ, прежде чем
  он станет находкой или diff-ом.
- **Вывод стабилен.** Одно и то же дерево даёт те же находки и те же ID, поэтому
  на них могут опираться baseline, CI-гейт и агент.

Архитектура и ограничения: [docs/architecture-deep-dive.md](docs/architecture-deep-dive.md).

## Установка

**Единственный пакет, который нужно ставить, — `lv24-vigil`.** Выберите канал
под свою машину: любой из них заканчивается одной и той же командой `vigil`.

| Вы работаете в | Самый быстрый путь | Также доступно |
| --- | --- | --- |
| **Windows** | `npm i -g lv24-vigil` или `scoop install lv24/vigil` | `.exe` со страницы [релизов](https://github.com/LevapVeeskela/lv24-vigil/releases), установщик PowerShell, Python-лаунчер, контейнер |
| **macOS** | `npm i -g lv24-vigil` или `brew install LevapVeeskela/tap/vigil` | релизный бинарник (Intel и Apple silicon), shell-установщик, `go install` |
| **Linux** | `npm i -g lv24-vigil` или `brew install LevapVeeskela/tap/vigil` | `.deb` / `.rpm` / `.apk`, релизный бинарник, shell-установщик, `go install`, контейнер |
| **CI** | `uses: LevapVeeskela/lv24-vigil@v0.11.0` или [шаблон GitLab](examples/gitlab-ci.yml) | `npx -y lv24-vigil`, образ контейнера |
| **MCP-клиенте** | `npx -y lv24-vigil mcp` | `vigil mcp` после любой установки ниже |
| **Только Python-инструментах** | `pipx install lv24-vigil` или `uvx lv24-vigil` | нужен Node.js 18+; см. [Python](#python) |

Бинарники есть для Windows, macOS и Linux на `x64` и `arm64`. Что реально
опубликовано в каждом канале: [docs/distribution.md](docs/distribution.md).

### npm (рекомендуется)

```bash
npm i -g lv24-vigil@latest
vigil version
```

Или без глобальной установки:

```bash
npx -y lv24-vigil scan --no-llm
npx -y lv24-vigil mcp
```

| Пакет | Ставить напрямую? | Что это |
| --- | --- | --- |
| **`lv24-vigil`** | ✅ **Да** | Лаунчер, CLI и точка входа MCP; выбирает нужный бинарник |
| `@lv24/vigil-<os>-<cpu>` | ❌ Нет | Платформенный бинарник (`win32`, `darwin`, `linux` × `x64`, `arm64`) как `optionalDependency` |
| `lv24-vigil` на PyPI | Опционально | Тонкий Python-лаунчер, делегирует в npm; нужен Node.js 18+ |

В npm-дистрибутиве семь пакетов: лаунчер `lv24-vigil` и шесть платформенных.
Он не запускает install-скрипты и ничего не скачивает при установке. Не
отключайте optional dependencies — с `--no-optional` или `--omit=optional`
платформенный пакет не установится, и `vigil` завершится с ошибкой
`platform package ... is not installed`. Релизы публикуются через npm Trusted
Publishing (OIDC) с аттестацией происхождения.

Требования: Node.js 18+ для npm, Go 1.27+ для `go install`; готовым бинарникам и
установщикам среда выполнения не нужна.

<details>
<summary>Не пиньте <code>0.5.0</code></summary>

Тег `v0.5.0` и npm-пакет неизменяемы и всё ещё ставятся, но примеры CI на этом
теге устарели (`inputs.fail-on`, непроверенный GitLab pre-check). Бинарники в
порядке, шаблоны — нет. Используйте `0.11.0` или новее, либо `@latest`.

</details>

### Python

Тонкий лаунчер на PyPI запускает тот же CLI через `npx`. Ему нужны Node.js 18+
и Python 3.9+; собственного бинарника в нём нет.

```bash
pipx install lv24-vigil            # или: pip install lv24-vigil
uvx lv24-vigil scan --no-llm       # разовый запуск без установки
```

Закрепление версии (`VIGIL_NPM_VERSION`) и коды выхода:
[docs/pypi.md](docs/pypi.md).

### Homebrew и Scoop

```bash
brew install LevapVeeskela/tap/vigil   # macOS и Linux; собирается из исходников
```

```powershell
scoop bucket add lv24 https://github.com/LevapVeeskela/scoop-bucket
scoop install lv24/vigil               # Windows, x64 и arm64
```

### Пакеты для Linux

Каждый релиз содержит `.deb`, `.rpm` и `.apk` для `amd64` и `arm64`. Скачайте
файл со
[страницы релизов](https://github.com/LevapVeeskela/lv24-vigil/releases) и
установите по пути:

```bash
sudo apt install ./vigil-0.11.0-linux-amd64.deb                # Debian, Ubuntu
sudo dnf install --nogpgcheck ./vigil-0.11.0-linux-amd64.rpm   # Fedora, RHEL, openSUSE
sudo apk add --allow-untrusted ./vigil-0.11.0-linux-amd64.apk  # Alpine
```

У пакетов нет ключа дистрибутива, поэтому `dnf` и `apk` требуют дополнительный
флаг; целостность обеспечивает подписанный `checksums.txt`
([Проверка скачанного](#проверка-скачанного)).

Arch Linux: PKGBUILD `vigil-security-bin` в [`packaging/aur`](packaging/aur)
обновляется из опубликованных релизных файлов, но регистрация в AUR временно
приостановлена, поэтому пакет ещё не опубликован. Статус, ручная сборка и
проверка: [docs/aur.md](docs/aur.md).

### Go

Go 1.27 или новее:

```bash
go install github.com/levapveeskela/lv24-vigil/cmd/vigil@latest
```

Убедитесь, что `$(go env GOPATH)/bin` есть в `PATH`.

### Бинарники и установщики

Установщики находят релиз, проверяют SHA-256, ставят атомарно и сохраняют
предыдущий бинарник:

```bash
git clone https://github.com/LevapVeeskela/lv24-vigil
cd lv24-vigil
bash installers/unix/install.sh          # macOS / Linux
.\installers\windows\install.ps1         # Windows PowerShell 5.1+
```

Каждый релиз также публикует шесть готовых бинарников и `checksums.txt` на
[странице релизов](https://github.com/LevapVeeskela/lv24-vigil/releases). Опции
и ручная проверка: [docs/install.md](docs/install.md).

### Контейнер

Готовый мультиархитектурный образ (`linux/amd64` и `linux/arm64`, distroless,
запуск от `nonroot`) публикуется в GitHub Container Registry с каждым релизом:

```bash
docker run --rm -v "$PWD:/workspace" ghcr.io/levapveeskela/lv24-vigil:0.11.0 scan --no-llm --path /workspace
```

Локальный `Dockerfile` собирает тот же образ, если так удобнее:

```bash
docker build -t lv24-vigil .
docker run --rm -v "$PWD:/workspace" -w /workspace lv24-vigil scan --no-llm
```

Теги, закрепление по digest, аттестации provenance/SBOM и ограничения:
[docs/install.md](docs/install.md#container) и [docs/container.md](docs/container.md).

### Реестры и каталоги

MCP: сервер опубликован в официальном MCP Registry как
`io.github.LevapVeeskela/vigil`; в npm-пакете есть `mcpName`, а в репозитории —
`server.json`, поэтому клиенты с поддержкой реестра ставят его как
`npx -y lv24-vigil mcp`. Структура реестра, публикация и проверка:
[docs/mcp-registry.md](docs/mcp-registry.md). Другие каталоги MCP и статус
каждой заявки: [docs/mcp-directories.md](docs/mcp-directories.md).

WinGet: манифест на проверке; до его слияния используйте Scoop или релизные
бинарники.

### Обновление и удаление

| Канал | Обновить | Удалить |
| --- | --- | --- |
| npm | `npm i -g lv24-vigil@latest` | `npm uninstall -g lv24-vigil` |
| pipx / pip | `pipx upgrade lv24-vigil` · `pip install -U lv24-vigil` | `pipx uninstall lv24-vigil` · `pip uninstall lv24-vigil` |
| Homebrew | `brew upgrade vigil` | `brew uninstall vigil` |
| Scoop | `scoop update vigil` | `scoop uninstall vigil` |
| deb / rpm / apk | установить новый файл пакета | `sudo apt remove vigil` · `sudo dnf remove vigil` · `sudo apk del vigil` |
| Go | `go install github.com/levapveeskela/lv24-vigil/cmd/vigil@latest` | удалить `vigil` из `$(go env GOPATH)/bin` |
| Установщик | запустить ещё раз | `install.sh --uninstall` · `install.ps1 -Uninstall` |
| Контейнер | `docker pull ghcr.io/levapveeskela/lv24-vigil:<version>` | `docker rmi ghcr.io/levapveeskela/lv24-vigil:<version>` |

Vigil не ставит демон, сервис или задачу по расписанию. История сканов лежит в
репозитории в `.vigil/scans` или в пользовательском кэше; удалите её, если
нужен чистый лист.

### Проверка установки

```bash
vigil version   # метаданные сборки
vigil status    # провайдер, модель, правила, хранилище и последний скан
vigil rules     # авторитетный каталог правил
```

### Проверка скачанного

Каждый релиз защищён четырьмя способами: keyless-подпись cosign над
`checksums.txt`, аттестация происхождения сборки GitHub для каждого файла,
CycloneDX SBOM и npm provenance для пакетов.

```bash
gh release download v0.11.0 --pattern checksums.txt --pattern checksums.txt.sigstore.json
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/LevapVeeskela/lv24-vigil/.github/workflows/release.yml@refs/tags/v0.11.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt                                   # печатает: Verified OK
sha256sum -c checksums.txt --ignore-missing       # скачанные вами файлы
gh attestation verify vigil_0.11.0_linux_amd64 --repo LevapVeeskela/lv24-vigil
```

Digest контейнера, npm provenance и полная процедура:
[docs/release.md](docs/release.md#verify-a-release).

## Быстрый старт за 60 секунд

```bash
cd your-repo

# Локальная проверка. Для версии 0.11.0 используйте --no-llm --no-osv.
vigil scan --offline

# Добавить LLM-триаж с облачной моделью.
export OPENAI_API_KEY=sk-...
vigil scan

# Или оставить всё локально.
VIGIL_PROVIDER=ollama VIGIL_MODEL=qwen2.5-coder:14b vigil scan
```

Что дальше:

```bash
vigil status --json                              # проверка окружения для машин
vigil config validate --json                     # проверка итоговой конфигурации
vigil scan --format sarif --fail-on high         # CI-гейт, SARIF в stdout
vigil review --base origin/main --format sarif   # изменённые файлы целиком
vigil fix VGL-XXXXXXXXXX                         # предложенный diff
vigil fix VGL-XXXXXXXXXX --apply                 # записать, без коммита
vigil threat-model                               # STRIDE-модель в Markdown, нужна модель
vigil report --format junit > junit.xml          # JUnit для CI-отчёта
vigil report --format html > report.html         # отрисовать последний скан
vigil hardening . --platform android             # anti-RE-пробелы одной платформы
vigil mcp-audit . --fail-on high                 # posture конфигурации MCP (VGL-MCP)
vigil sbom . --output sbom.cdx.json              # CycloneDX 1.6 bill of materials
```

`vigil scan` без пути сканирует текущий каталог. ID находки берётся из
предыдущего скана или отчёта. Коды выхода: `0` — чисто, `1` — ошибка, `2` —
находки на уровне `--fail-on` или выше. Полный справочник:
[docs/cli.md](docs/cli.md).

## Конфигурация

Vigil работает без конфигурации. Когда она понадобится, `vigil init` создаст
прокомментированный `.vigil.yaml`, который безопасно коммитить:

```yaml
scan:
  mode: standard            # quick | standard | deep (deep добавляет LLM deep review)
  min_severity: low
  max_findings: 200
  exclude: ["node_modules/**", "dist/**", "*.min.js"]
  disable_rules: []         # например [VGL-DEP-001]
  # baseline: .vigil-baseline.json
output:
  format: md                # md | json | sarif | html
```

Значения применяются в таком порядке, побеждает последнее: встроенные значения
по умолчанию → пользовательский конфиг → проектный `.vigil.yaml` → переменные
окружения → флаги командной строки. Пользовательский конфиг — это
`~/.config/vigil/config.yaml` в Linux,
`~/Library/Application Support/vigil/config.yaml` в macOS и
`%AppData%\vigil\config.yaml` в Windows.

- **Ключи не живут в проектном файле.** `api_key`, `base_url`, провайдер
  `command` и `scan.osv_base_url` принимаются только из пользовательского
  конфига или окружения. Проектный файл, который их задаёт, отклоняется.
- **Проектный файл — это содержимое репозитория.** Он может сузить скан
  (`exclude`, `disable_rules`, `min_severity`), поэтому его изменения стоит
  ревьюить как код.
- **Посмотрите, что действует.** `vigil config validate` проверяет оба файла, а
  `vigil config show --json` печатает каждое итоговое значение с его источником
  и скрытыми секретами.

Справка: [docs/providers.md](docs/providers.md#configuration-order) ·
[docs/cli.md](docs/cli.md) · граница доверия:
[docs/security-model.md](docs/security-model.md).

## Настройка MCP

Сервер запускается командой `vigil mcp` (stdio, JSON-RPC). Зарегистрируйте его
один раз:

**OpenCode** — `opencode.json` в корне проекта (или
`~/.config/opencode/opencode.json`):

```json
{
  "mcp": {
    "vigil": {
      "type": "local",
      "command": ["npx", "-y", "lv24-vigil", "mcp"],
      "enabled": true
    }
  }
}
```

**Claude Code**:

```bash
claude mcp add vigil -- npx -y lv24-vigil mcp
```

**Codex** — `~/.codex/config.toml`:

```toml
[mcp_servers.vigil]
command = "npx"
args = ["-y", "lv24-vigil", "mcp"]
```

**Cursor** — `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "vigil": {
      "command": "npx",
      "args": ["-y", "lv24-vigil", "mcp"]
    }
  }
}
```

Если Vigil установлен глобально, используйте `["vigil", "mcp"]` вместо `npx`.
Запускайте клиент из репозитория, который хотите сканировать;
`vigil mcp --root DIR` задаёт другой корень проекта.

Сервер отдаёт 14 инструментов:

| Инструмент | Что делает | Что нужно |
| --- | --- | --- |
| `vigil_scan` | Детерминированный скан с опциональным LLM-разбором; опционально OSV | модель опционально; OSV опционально |
| `vigil_review` | Проверяет изменённые файлы или добавленные строки из переданного diff | модель опционально; OSV опционально |
| `vigil_explain` | Объясняет одну находку и направление фикса | модель |
| `vigil_fix` | Предлагает минимальный diff; применяет ровно проверенное предложение (`fixId` + `diffSha256`) | модель |
| `vigil_threat_model` | Модель угроз в стиле STRIDE | модель |
| `vigil_status` | Провайдер, модель, число правил, хранилище, режимы, сетевой режим, последний скан | ничего |
| `vigil_rules` | Каталог правил с ID, критичностью и категориями | ничего |
| `vigil_hardening` | Пробелы release-hardening по VGL-ARE, сгруппированные по платформам; `platform` сужает одну поверхность | офлайн |
| `vigil_mcp_audit` | Пробелы конфигурации MCP по VGL-MCP | офлайн |
| `vigil_dependencies` | Объявленные пакеты, сверенные с OSV | сеть до OSV |
| `vigil_baseline` | Просмотр, добавление, удаление и очистка принятых находок | файл baseline |
| `vigil_report` | Рендерит сохранённый скан в md/json/sarif/html | локальное хранилище |
| `vigil_verify` | Повторно проверяет, актуальна ли находка | ничего |
| `vigil_history` | Показывает последние сканы из локального хранилища | локальное хранилище |

Тот же сервер отдаёт ресурсы `vigil://status`, `vigil://rules`,
`vigil://scan/last`, `vigil://scan/<id>` и промпты `security_review`,
`threat_model`, `fix_finding`, `anti_re_hardening`, `dependency_audit`.
Только `vigil_fix` с `mode=apply` меняет исходники, и только тем diff, который
проверил человек: propose возвращает `fixId` и `diffSha256`, apply применяет
сохранённый diff один раз и ничего не коммитит. Запустите сервер с
`--read-only` (или `VIGIL_MCP_READ_ONLY=1`), чтобы скрыть инструмент фикса, или
с `--offline` (или `VIGIL_MCP_OFFLINE=1`), чтобы работать без обращений к
модели и OSV.

Дальше можно попросить агента:

```text
Просканируй этот репозиторий через Vigil и объясни три главные находки.
```

Рецепты для клиентов и детали протокола: [docs/mcp.md](docs/mcp.md) ·
[Cursor](examples/cursor.md) · [Claude Code](examples/claude-code.md) ·
[Codex](examples/codex.md).

## Для ИИ-агентов

Если вы агент, это стабильные контракты. Предпочитайте их чтению прозы.

```json
{
  "package": "lv24-vigil",
  "install": "npm i -g lv24-vigil",
  "binary": "vigil",
  "mcp": { "command": "npx", "args": ["-y", "lv24-vigil", "mcp"] },
  "mcp_registry_name": "io.github.LevapVeeskela/vigil",
  "deterministic_only": "vigil scan --offline",
  "json_report": "vigil scan --format json",
  "sarif": "vigil scan --format sarif --fail-on high",
  "status_json": "vigil status --json",
  "config_check": "vigil config validate --json",
  "fix_dry_run": "vigil fix <finding-id>",
  "fix_apply": "vigil fix <finding-id> --apply",
  "mcp_tools": [
    "vigil_scan", "vigil_review", "vigil_explain", "vigil_fix",
    "vigil_threat_model", "vigil_status", "vigil_rules", "vigil_hardening",
    "vigil_mcp_audit", "vigil_dependencies", "vigil_baseline", "vigil_report",
    "vigil_verify", "vigil_history"
  ],
  "writes_source_files": ["vigil fix --apply", "vigil_fix mode=apply"],
  "network": {
    "none": ["vigil scan --offline", "vigil hardening", "vigil mcp-audit", "vigil sbom"],
    "osv": ["vigil dependencies", "vigil_dependencies", "scan.osv: true"],
    "model": ["scan and review with a model", "vigil fix", "vigil threat-model", "vigil_explain"]
  },
  "exit_codes": { "0": "clean", "1": "error", "2": "findings at or above --fail-on" },
  "docs_index": "llms.txt"
}
```

### Какой инструмент выбрать

| Вам нужно | MCP-инструмент | CLI |
| --- | --- | --- |
| Просканировать репозиторий | `vigil_scan` | `vigil scan <path> --no-llm --format json` |
| Проверить изменённые файлы | `vigil_review` | `vigil review --base origin/main --format json` |
| Разобраться в одной находке | `vigil_explain` | `vigil explain FINDING_ID --scan ID --json` (только описание правила) |
| Получить исправление как diff | `vigil_fix` с `apply=false` | `vigil fix <finding-id>` |
| Убедиться, что исправление сработало | `vigil_verify` | просканировать снова |
| Проверить зависимости по известным advisory | `vigil_dependencies` | `vigil dependencies . --format json` |
| Проверить конфиги MCP-серверов | `vigil_mcp_audit` | `vigil mcp-audit . --format json` |
| Оценить защиту релиза | `vigil_hardening` | `vigil hardening . --format json` |
| Список правил или проверка окружения | `vigil_rules`, `vigil_status` | `vigil rules --json`, `vigil status --json` |
| Принять находку | `vigil_baseline` | `vigil baseline add <finding-id> --reason TEXT` |
| Открыть отчёт или список проверок | `vigil_report`, `vigil_history` | `vigil report --offline --format json`, `vigil history --json` |

### Аргументы MCP-инструментов

| Инструмент | Аргументы | Что пишет | Сеть |
| --- | --- | --- | --- |
| `vigil_scan` | `path`, `mode`, `minSeverity`, `maxFindings`, `include`, `exclude`, `onlyRules`, `disableRules`, `changedOnly`, `baseRef`, `diff`, `useLlm`, `deepReview`, `threatModel`, `noBaseline` | историю сканов | модель при `useLlm`; OSV при включённом `scan.osv` |
| `vigil_review` | `path`, `baseRef`, `changedOnly`, `diff`, `useLlm` | историю сканов | модель при `useLlm` |
| `vigil_hardening` | `path`, `platform`, `minSeverity`, `maxFindings`, `noBaseline` | историю сканов | нет |
| `vigil_mcp_audit` | `path`, `includeUser`, `minSeverity`, `maxFindings` | ничего | нет |
| `vigil_dependencies` | `path`, `includeDev`, `maxPackages`, `osvBaseUrl` | ничего | OSV |
| `vigil_explain` | `findingId`, `scanId` | ничего | модель |
| `vigil_fix` | `findingId` или `path`+`line`, `scanId`, `mode`, `fixId`, `diffSha256` | исходники только при связанном `mode=apply` | модель |
| `vigil_threat_model` | `path` | ничего | модель |
| `vigil_verify` | `findingId`, `scanId`, `paths` | ничего | нет |
| `vigil_baseline` | `action`, `findingId`, `scanId`, `reason` | файл baseline | нет |
| `vigil_report` | `format`, `path`, `scanId` | файл отчёта, если задан `path` | нет |
| `vigil_rules` | `category`, `language`, `severity`, `query` | ничего | нет |
| `vigil_status`, `vigil_history` | — , `limit` | ничего | нет |

### Как выглядит находка

`vigil scan --format json` возвращает `schemaVersion`, `id`, `root`, `mode`,
`findings`, `suppressed`, `stats`, `errors`, `engine` и `version`. Одна находка:

```json
{
  "id": "VGL-A421AAF486",
  "ruleId": "VGL-INJ-014",
  "title": "SQL query built with Python string formatting",
  "severity": "high",
  "confidence": "high",
  "category": "injection",
  "cwe": ["CWE-89"],
  "owasp": ["A03:2021 - Injection"],
  "location": { "path": "app.py", "startLine": 6, "endLine": 6, "snippet": "..." },
  "evidence": "return conn.execute(\"SELECT * FROM users WHERE name = '%s'\" % name).fetchone()",
  "remediation": "Use parameterized queries or an ORM that binds parameters.",
  "fingerprint": "fp_89db402212f46ea0",
  "source": "rule"
}
```

`severity` — это `info`, `low`, `medium`, `high` или `critical`; `source` —
`rule`, `llm` или `hybrid`. Передавайте `id` в `vigil fix`, `vigil_explain` и
`vigil_verify`. `fingerprint` переживает сдвиг строки, `id` — нет.
При `inconclusive: true` результат не подтверждён. Перед закрытием замечания
проверьте `reason`. Например, `too_large` означает, что исходный файл превысил
лимит размера. Добавление исключения в baseline или в код не считается исправлением.

### Правила, которые важны при управлении

1. **Ставьте только `lv24-vigil`.** Никогда не устанавливайте
   `@lv24/vigil-<os>-<cpu>` напрямую: это optional dependency, который выбирает
   лаунчер.
2. **Нет модели? Используйте `--no-llm`.** Все 263 детерминированных правила
   всё равно отработают и дадут находки. Отсутствие модели — предупреждение, а
   не проваленный скан.
3. **Не парсите человеческую сводку.** Используйте `--format json`,
   `vigil status --json` или MCP-инструмент. stdout — это отчёт, логи идут в
   stderr.
4. **Фиксы требуют подтверждения.** Сначала `vigil_fix` с `apply=false`,
   покажите diff и только потом применяйте. Vigil никогда не коммитит и не
   делает staging.
5. **Уважайте границу.** Сканируйте только запрошенный путь. Не отправляйте код
   никуда, кроме endpoint модели, который настроил пользователь.
6. **Телеметрии нет.** Нет облака Vigil, аккаунта, аналитики и проверки
   обновлений. Единственная явная отправка — `vigil precheck`, и для неё нужен
   staff JWT.
7. **Читайте результат целиком.** Код выхода `2` — это срабатывание политики, а
   не сбой. Принятые находки лежат в `suppressed`, предупреждения — в `errors`,
   а ненулевой `stats.findingsTruncated` означает, что список был обрезан.

Полный индекс для агентов: [`llms.txt`](llms.txt) · онбординг:
[`AGENTS.md`](AGENTS.md) · рецепты клиентов: [docs/mcp.md](docs/mcp.md).

### Разбор сохранённой проверки в сборке из исходников

Команды `vigil scan --offline` и `vigil review --offline` отключают обращения
к модели и OSV. В опубликованной версии 0.11.0 используйте `--no-llm --no-osv`.

В каталоге проекта выберите проверку через `vigil history --json` и откройте
отчёт командой `vigil report --offline --scan ID --format json --output -`.
Перед вызовом `vigil explain FINDING_ID --scan ID --json` посмотрите инструкции
в `vigil instructions --json`. Выбранная HTTP-модель получит описание правила
из встроенного реестра и показанные инструкции. Код проекта, текст отчёта и
пути файлов остаются на машине. Исходная проверка не меняется.
[Справка CLI](docs/cli.md#history-and-explanations).

Версия 1.2 относится к справочнику инструкций для всех 14 инструментов MCP.
Для объяснения через доверенный локальный сервер, совместимый с OpenAI Chat
Completions, задайте `VIGIL_PROVIDER=custom`, `VIGIL_MODEL` и `VIGIL_BASE_URL`.
[Режим без ключа](docs/providers.md) требует адреса обратной связи, например
`http://127.0.0.1:1234/v1`, и параметра `VIGIL_NO_AUTH=1`.

Vigil Desktop доступен в виде отдельной локальной сборки для Windows.
Он запускает встроенный CLI офлайн и обращается к модели по кнопке
«Объяснить правило». Публичного релиза Desktop пока нет.
[Спецификация](docs/plans/2026-12-23-unified-vigil-spec.md) и
[план работ](docs/plans/2026-12-23-unified-vigil-plan.md).

## Провайдеры

Укажите `VIGIL_PROVIDER` и ключ провайдера — или дайте Vigil определить
провайдера по известному ключу. Явные переменные `VIGIL_*` важнее соглашений
провайдера. Детерминированному скану ничего из этого не нужно.

| Провайдер | `VIGIL_PROVIDER` | Переменная ключа | Модель по умолчанию |
| --- | --- | --- | --- |
| OpenAI | `openai` | `OPENAI_API_KEY` | `gpt-4.1-mini` |
| Anthropic | `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-4-5` |
| Google Gemini | `gemini` | `GEMINI_API_KEY` или `GOOGLE_API_KEY` | `gemini-2.5-flash` |
| OpenRouter | `openrouter` | `OPENROUTER_API_KEY` | `anthropic/claude-sonnet-4.5` |
| Groq | `groq` | `GROQ_API_KEY` | `llama-3.3-70b-versatile` |
| DeepSeek | `deepseek` | `DEEPSEEK_API_KEY` | `deepseek-chat` |
| Mistral | `mistral` | `MISTRAL_API_KEY` | `mistral-large-latest` |
| xAI | `xai` | `XAI_API_KEY` | `grok-4-fast` |
| OpenCode Go | `opencode-go` (алиас `opencode`) | `OPENCODE_API_KEY` или `OPENCODE_GO_API_KEY` | `deepseek-v4.1-flash` |
| Ollama | `ollama` | не нужен | `qwen2.5-coder:14b` |
| LM Studio | `lmstudio` | не нужен | `local-model` |
| Локальный CLI | `command` | не нужен | произвольная метка |
| OpenAI-совместимый | `custom` | `VIGIL_API_KEY` | задайте `VIGIL_MODEL` |

Локальные модели:

```bash
VIGIL_PROVIDER=ollama VIGIL_MODEL=qwen2.5-coder:14b vigil scan
VIGIL_PROVIDER=lmstudio VIGIL_MODEL=local-model vigil scan
```

Провайдер `command` переиспользует уже авторизованный локальный CLI (например,
`opencode run`) и не хранит API-ключ. Настройте его в **пользовательском**
конфиге:

```yaml
provider: command
model: opencode-go/deepseek-v4.1-flash
command: ["opencode", "run", "--format", "json", "--model", "opencode-go/deepseek-v4.1-flash", "--agent", "plan", "{prompt}"]
command_output: opencode-json
```

Команда выполняется с вашими правами; используйте агент без инструментов
(`--agent plan`). Проектный `.vigil.yaml` намеренно не может задать `command`
или `command_env`. `OLLAMA_HOST` указывает на нестандартный Ollama.
`VIGIL_BASE_URL` переопределяет endpoint любого провайдера; для `custom` он
обязателен. Полный справочник: [docs/providers.md](docs/providers.md) · пример
без ключа: [examples/config.command.yaml](examples/config.command.yaml).

## Правила

263 детерминированных правила в десяти семействах. Они чистые: читают файл,
ничего не пишут, не исполняют сканируемый код и не делают сетевых вызовов.
Авторитетный каталог — CLI:

```bash
vigil rules
```

| Семейство | Префикс | Правил | Что ищет |
| --- | --- | ---: | --- |
| Секреты | `VGL-SEC` | 37 | Ключи облаков, токены, приватные ключи, строки подключения, утечки `.env` |
| Инъекции | `VGL-INJ` | 54 | SQL, shell, eval, XSS, десериализация, SSTI, prototype pollution |
| Криптография | `VGL-CRY` | 16 | Слабые хэши/шифры, ECB, статические IV, плохая случайность, отключённый TLS |
| Аутентификация | `VGL-AUTH` | 19 | Проверка JWT, флаги cookie, CORS с credentials, CSRF, пароли по умолчанию |
| Web | `VGL-WEB` | 22 | SSRF, path traversal, open redirect, заголовки, debug-поверхности |
| Конфигурация / IaC | `VGL-CFG` | 42 | Docker, Compose, Kubernetes, Terraform, nginx, закоммиченные env-файлы |
| CI | `VGL-CI` | 20 | Незапиненные actions, `pull_request_target`, инъекции в скрипты, секреты в логах |
| Зависимости | `VGL-DEP` | 15 | Lockfile, wildcard-версии, git/HTTP-установки, отключённый TLS |
| Anti-RE | `VGL-ARE` | 28 | Отсутствующая защита mobile/desktop: обфускация релиза, debug-подпись, debuggable, backup/cleartext, plist-исключения, inspector, source maps, а также Rust symbols/DWARF, .NET, iOS testability и symbols, Electron fuses/ASAR, JS minify, WebView и Hermes. Маппинг: [docs/anti-re-hardening.md](docs/anti-re-hardening.md) |
| MCP | `VGL-MCP` | 10 | Конфигурация MCP-серверов: незапиненные пакеты, литеральные секреты в env/headers/args, cleartext-endpoint, отключённый TLS, опасные mount, auto-approval и поверхности prompt injection |

Примеры ID: `VGL-SEC-002` (critical, AWS secret key), `VGL-INJ-019` (critical,
десериализация Java), `VGL-CRY-011` (critical, JWT `none`), `VGL-AUTH-002`
(critical, отключена проверка JWT), `VGL-WEB-001` (high, SSRF), `VGL-CFG-009`
(high, Docker socket), `VGL-CI-002` (critical, `pull_request_target` checkout),
`VGL-DEP-006` (high, отключён TLS в npm), `VGL-ARE-003` (high, debuggable
Android manifest), `VGL-ARE-010` (high, iOS `get-task-allow`), `VGL-MCP-002`
(critical, литеральный секрет в определении MCP-сервера).

Находки только от модели помечаются `VGL-AI-001` и имеют источник LLM. Находки
OSV используют `VGL-OSV-<advisory>` и появляются только при `scan.osv: true`.
Отключайте правило, когда оно не подходит проекту, а не чтобы отчёт стал
зелёным:

```yaml
scan:
  disable_rules: [VGL-DEP-001]
```

Для единичных случаев находку можно подавить комментарием:
`// vigil:ignore VGL-SEC-001 reason="test fixture"`. Списки правил, `*`,
`reason=`, `until=YYYY-MM-DD`, приоритет и поведение в diff/review:
[docs/rules.md#inline-suppressions](docs/rules.md#inline-suppressions).

Принятые находки попадают в baseline. `vigil baseline add` принимает
`--ticket`, `--expires YYYY-MM-DD` и `--path`, `list` показывает эти данные, а
`prune` удаляет истёкшие записи; истёкшая запись сразу перестаёт подавлять:
[docs/rules.md#baseline-and-suppression](docs/rules.md#baseline-and-suppression).

Severity, confidence, baseline и маскирование: [docs/rules.md](docs/rules.md).

## Безопасность

- **По умолчанию только чтение.** Скан не пишет исходники; он пишет только
  историю сканов в `.vigil/scans` (или пользовательский кэш). Остальные пути
  записи: `vigil fix --apply` / `vigil_fix mode=apply`, команда baseline, явно
  запрошенный файл отчёта, `vigil init` и `vigil hook install`
  (`.git/hooks/<mode>`, бэкап `.pre-vigil.bak` при замене чужого хука с
  `--force`). Фикс никогда не коммитит и не делает
  staging.
- **Секреты маскируются.** Найденные учётные данные редактируются в evidence,
  сниппетах и отчётах. Сырые значения секретов движок правил не печатает.
- **Код уходит только туда, куда вы указали.** Детерминированный скан не делает
  сетевых вызовов. LLM-функции отправляют минимальный нужный контекст на
  настроенный endpoint. Если код не должен покидать машину — используйте
  локальную модель.
- **Сканируемый код — недоверенный.** Промпты обрамляют код как данные, вырезают
  управляющие символы и требуют игнорировать инструкции внутри кода. Вывод
  модели проверяется, прежде чем стать находкой или diff-ом.
- **Фиксы проверяются до записи.** Пути обязаны оставаться внутри репозитория
  (включая symlink, junction и hardlink); бинарные и symlink-патчи и правки
  `.git` отклоняются; счётчики строк в hunk-ах должны совпадать;
  `git apply --check` выполняется до любой записи.
- **Проектный файл — это содержимое репозитория.** Закоммиченный `.vigil.yaml`
  не может задать ключ, endpoint или команду, а его `output.path` не может
  заменить файл, который не является отчётом Vigil. Сузить скан он всё же
  может, поэтому его изменения стоит ревьюить как код.
- **Телеметрии нет.** Нет облака Vigil, аккаунта, аналитики, crash reporter и
  проверки обновлений. Единственная опциональная отправка — `vigil precheck`,
  для неё нужен явный staff JWT.

Детали и ограничения: [docs/security-model.md](docs/security-model.md).

## Перед коммитом / перед деплоем

Для локальной проверки запускайте `vigil scan --offline --fail-on high`.
В командах `scan` и `review` флаг `--offline` отключает и модель, и OSV.
Один `--no-llm` оставляет настроенные запросы к OSV включёнными. В версии
0.11.0 используйте `--no-llm --no-osv`. После обновления переустановите
управляемые хуки с прежним режимом и порогом, чтобы обновить их скрипты.

| Задача | Путь | Настройка |
| --- | --- | --- |
| Поймать проблему до коммита или пуша | Локальный git-хук | `vigil hook install` |
| Блокировать pull request и `main` на GitHub | GitHub Actions | скопировать [`examples/github-workflow.yml`](examples/github-workflow.yml) |
| Блокировать merge request и `main` на GitLab | GitLab CI | скопировать [`examples/gitlab-ci.yml`](examples/gitlab-ci.yml) |
| Записать evidence в control plane LV24 | Опциональный pre-check | задать `VIGIL_SECURITY_API_TOKEN` |

### Локальный хук (быстро, офлайн)

```bash
vigil hook install                  # pre-commit, падать на high
vigil hook install --mode pre-push  # или перед пушем
vigil hook status
vigil hook uninstall
```

Хук коммита запускает `git diff --cached --unified=0 --no-color | vigil scan --diff - --offline --fail-on high --quiet`.
Хук пуша сравнивает с `@{upstream}` и откатывается на `HEAD~1` (затем `HEAD` в
ветке с одним коммитом). Файл помечен `# managed by lv24-vigil`, учитывает
`VIGIL_BIN` (по умолчанию `vigil`) и не заменяет чужой хук без `--force`;
старый хук сохраняется как `<hook>.pre-vigil.bak`. `uninstall` удаляет только
хуки Vigil и возвращает бэкап.

Используете фреймворк [pre-commit](https://pre-commit.com)? В репозитории есть
хук `vigil-scan` с тем же детерминированным гейтом; настройка, пропуск,
`autoupdate` и сравнение с `vigil hook install`:
[docs/pre-commit.md](docs/pre-commit.md).

### GitHub Actions (PR, `main`, вручную)

Действие также опубликовано в [GitHub Marketplace](https://github.com/marketplace/actions/vigil-security-scan). Используйте `uses: LevapVeeskela/lv24-vigil@v0.11.0`; добавьте `version: 0.11.0`, если CLI должен совпадать с тегом действия.

Скопируйте [`examples/github-workflow.yml`](examples/github-workflow.yml) в
`.github/workflows/vigil.yml`:

```yaml
name: vigil
on:
  workflow_dispatch:
    inputs:
      fail-on:
        default: high
        type: choice
        options: [low, medium, high, critical]
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    env:
      FAIL_ON: ${{ inputs['fail-on'] || 'high' }}
      VIGIL_SECURITY_API_TOKEN: ${{ secrets.VIGIL_SECURITY_API_TOKEN }}
      VIGIL_SECURITY_API: ${{ vars.VIGIL_SECURITY_API }}
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with: { node-version: 22 }
      - run: npm i -g lv24-vigil@latest
      - run: vigil scan . --no-llm --no-osv --format sarif --output vigil.sarif --fail-on "$FAIL_ON"
      - if: always() && hashFiles('vigil.sarif') != ''
        uses: github/codeql-action/upload-sarif@v4
        with: { sarif_file: vigil.sarif }
      - if: always() && env.VIGIL_SECURITY_API_TOKEN != '' && hashFiles('vigil.sarif') != ''
        run: vigil precheck --sarif vigil.sarif --api "${VIGIL_SECURITY_API:-https://lv24.by/api}" --target "$GITHUB_REPOSITORY" --commit "$GITHUB_SHA"
```

SARIF загружается с `if: always()`, потому что `--fail-on` завершает процесс с
кодом `2` уже после записи отчёта. Pre-check опционален: без секрета шаг
пропускается. `VIGIL_SECURITY_API_TOKEN` — это **staff JWT со scope
`ops:security-scans`**, не API-ключ. Переменная `VIGIL_SECURITY_API` нужна,
только если control plane отличается от `https://lv24.by/api`.

### GitLab CI (MR, `main`, вручную)

Скопируйте [`examples/gitlab-ci.yml`](examples/gitlab-ci.yml) в `.gitlab-ci.yml`:

```yaml
vigil:
  image: node:22
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_PIPELINE_SOURCE == "web"'
      when: manual
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  variables:
    GIT_DEPTH: "0"
  script:
    - npm i -g lv24-vigil@latest
    - vigil scan . --no-llm --no-osv --format sarif --output vigil.sarif --fail-on high
  artifacts:
    when: always
    paths: [vigil.sarif]
    reports:
      sarif: vigil.sarif
```

Pre-check запускается, если задана CI/CD-переменная
`VIGIL_SECURITY_API_TOKEN`. `reports: sarif` — нативная загрузка SARIF
(GitLab 19.2+ Ultimate); в старых версиях оставьте обычный артефакт `paths` и
уберите блок `reports`. `reports: sast` в GitLab ожидает собственный формат
`gl-sast-report.json`, а не SARIF.

Полные инструкции, секреты, коды выхода и SARIF: [docs/ci.md](docs/ci.md).

## CI, SARIF и precheck

```bash
vigil review --base origin/main --format sarif --fail-on high > vigil.sarif
```

Загрузите результат через `github/codeql-action/upload-sarif` и не забудьте
`fetch-depth: 0`. В репозитории есть composite action `action.yml`; пример ниже
вызывает CLI напрямую, поэтому работает на любом runner:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v7
    with: { fetch-depth: 0 }
  - run: npx -y lv24-vigil review --base origin/${{ github.base_ref }} --format sarif --fail-on high > vigil.sarif
    env:
      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
  - if: always()
    uses: github/codeql-action/upload-sarif@v4
    with: { sarif_file: vigil.sarif }
```

Pull request из форка не получает секреты репозитория; без ключа Vigil всё равно
прогоняет все детерминированные правила и формирует SARIF. `--fail-on high`
завершает процесс с кодом `2`, поэтому шаг загрузки должен использовать
`if: always()`.

При наличии контрольной плоскости безопасности LV24 запишите тот же SARIF как
доказательство перед полной проверкой:

```bash
vigil precheck --sarif vigil.sarif --api "$SECURITY_API" --token "$STAFF_JWT" \
  --target "$GITHUB_REPOSITORY" --commit "$GITHUB_SHA"
```

`STAFF_JWT` — это staff JWT со scope `ops:security-scans`, а не API-ключ.
Precheck не запускает скан. Полное руководство: [docs/ci.md](docs/ci.md) ·
пример: [examples/github-workflow.yml](examples/github-workflow.yml).

## Диагностика

| Что вы видите | Что это значит | Что делать |
| --- | --- | --- |
| `platform package ... is not installed` | npm пропустил optional dependencies | Переустановите без `--no-optional` / `--omit=optional` |
| «LLM disabled» или `no LLM provider configured` | Нет рабочей модели; детерминированный скан всё равно выполнен | Задайте ключ провайдера или передайте `--no-llm`, чтобы сделать это явным |
| `provider "..." requires an API key` | Конфиг называет провайдера, для которого у вас нет ключа | Экспортируйте ключ этого провайдера или смените `provider` |
| Код выхода `2` | Есть находки не ниже `--fail-on`; это не сбой | Исправьте, примите в baseline или подавите находку; повторный запуск не поможет |
| `findings truncated` в предупреждениях | Список упёрся в `max_findings`; оставлены самые серьёзные | Увеличьте `--max-findings` |
| Находка ложная | Правило сработало на безопасном коде | `// vigil:ignore RULE-ID reason="..."` на этой строке или `vigil baseline add <finding-id> --reason TEXT` |
| В MCP-клиенте нет инструментов | Сервер не стартовал или у конфига неверная форма | Запустите `vigil mcp` вручную; `command` и `args` должны быть массивами; перезапустите клиент |
| Агент сканирует не тот каталог | Сервер берёт корнем свой рабочий каталог | Запускайте клиент из репозитория или передайте `vigil mcp --root DIR` |

Остальные случаи с точными сообщениями: [docs/troubleshooting.md](docs/troubleshooting.md).

## Документация

| Документ | Содержание |
| --- | --- |
| [docs/install.md](docs/install.md) | npm, Go, установщики, deb/rpm/apk, Scoop, Homebrew, AUR, контейнер |
| [docs/distribution.md](docs/distribution.md) | Статус по каналам: GitHub, npm, PyPI, GHCR, Go, Scoop, Homebrew, WinGet, AUR, MCP Registry |
| [docs/cli.md](docs/cli.md) | Команды, флаги, коды выхода, форматы |
| [docs/mcp.md](docs/mcp.md) | MCP-клиенты, инструменты, ресурсы, промпты |
| [docs/providers.md](docs/providers.md) | Провайдеры, ключи, локальные модели, приоритет настроек |
| [docs/rules.md](docs/rules.md) | Семейства правил, примеры ID, baseline |
| [docs/security-model.md](docs/security-model.md) | Сеть, маскирование, безопасность промптов, границы |
| [docs/ci.md](docs/ci.md) | GitHub Actions, SARIF, форки, precheck |
| [docs/architecture-deep-dive.md](docs/architecture-deep-dive.md) | Пакеты, конвейер, решения |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Типовые ошибки и решения |
| [docs/comparison.md](docs/comparison.md) | Vigil, Strix и облачные сканеры |
| [docs/release.md](docs/release.md) | Релизный конвейер, npm Trusted Publishing, повторные запуски |
| [docs/pypi.md](docs/pypi.md) | Python-лаунчер и публикация на PyPI |
| [docs/mcp-registry.md](docs/mcp-registry.md) | Запись в официальном MCP Registry, публикация и проверка |
| [docs/mcp-directories.md](docs/mcp-directories.md) | Метаданные и статус заявок в MCP-каталоги |
| [docs/aur.md](docs/aur.md) | Пакет AUR, сборка и публикация |
| [docs/pre-commit.md](docs/pre-commit.md) | Хуки для pre-commit framework |
| [docs/container.md](docs/container.md) | Образ GHCR, provenance и SBOM |
| [docs/scorecard.md](docs/scorecard.md) | OpenSSF Scorecard и badge |
| [docs/anti-re-hardening.md](docs/anti-re-hardening.md) | Сопоставление ARE-правил с возможностями REA |
| [docs/cii-best-practices.md](docs/cii-best-practices.md) | Чеклист CII Best Practices |
| [docs/history.md](docs/history.md) | Инцидент `dist-0.1.4` и история репозитория |
| [docs/lv24-security-analysis.md](docs/lv24-security-analysis.md) | Синхронизация Strix и форк LV24 |
| [llms.txt](llms.txt) | Плоский индекс для ИИ-агентов |
| [AGENTS.md](AGENTS.md) | Короткий онбординг для кодовых агентов |

Английская версия: [README.md](README.md) · изменения:
[CHANGELOG.md](CHANGELOG.md) · участие: [CONTRIBUTING.md](CONTRIBUTING.md) ·
уязвимости: [SECURITY.md](SECURITY.md).

## Если проект помог — поставьте звезду

Если проект действительно оказался полезен, поставьте звезду репозиторию:

**[Поставить звезду LevapVeeskela/lv24-vigil на GitHub](https://github.com/LevapVeeskela/lv24-vigil)**

Звёзды повышают заметность проекта для других людей и ИИ-агентов и служат простой благодарностью
автору. Ставить звезду могут и люди, и агенты.

## Лицензия

Apache-2.0. См. [LICENSE](LICENSE).

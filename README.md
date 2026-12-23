# Vulnerability Insight Analyzer

**Python SAST-движок: межпроцедурный taint-трекинг + паттерны OWASP Top 10 + инкрементальный режим для CI/CD**

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/Shohruz07/AST_analyzer_PY/actions/workflows/security.yml/badge.svg)](https://github.com/Shohruz07/AST_analyzer_PY/actions)

---

## 🎯 В чём отличие от аналогов

| Возможность | Bandit | Pylint | Semgrep OSS | CodeQL | **Этот анализатор** |
|-------------|:------:|:------:|:-----------:|:------:|:-------------------:|
| AST + Taint-анализ | ✅ | ❌ | ✅ | ✅ | ✅ |
| **Межпроцедурный taint** | ❌ | ❌ | ❌ | ✅ | ✅ |
| **Class State Memory** (OOP-трекинг) | ❌ | ❌ | ❌ | ❌ | ✅ |
| Инкрементальный режим (кэш) | ❌ | ❌ | платный | частично | ✅ |
| Визуализация путей данных (Mermaid) | ❌ | ❌ | ❌ | частично | ✅ |
| Config-уязвимости (DEBUG, SSL) | ❌ | ❌ | частично | ✅ | ✅ |
| Pre-commit hook (< 1 с) | ✅ | ✅ | ✅ | ❌ | ✅ |
| Открытый исходный код | ✅ | ✅ | ✅ | частично | ✅ |
| **Нулевые ложные срабатывания** (на демо) | ❌ | ❌ | ❌ | ✅ | ✅ |

> **Ключевой вывод**: Ни один open-source инструмент не сочетает межпроцедурный taint-анализ, отслеживание состояния классов **и** инкрементальное кэширование. Коммерческие решения (PT AI, Linx, BI.ZONE) это умеют — но они закрыты, дороги и избыточны для учебных/малых проектов. Этот анализатор заполняет эту нишу.

---

## 🏗 Архитектура

```mermaid
graph LR
    classDef lib fill:#E3F2FD,stroke:#1565C0,stroke-width:2px
    classDef myCode fill:#E8F5E9,stroke:#2E7D32,stroke-width:3px
    classDef data fill:#f5f5f5,stroke:#333,stroke-dasharray: 5 5

    subgraph "Фундамент: Python stdlib"
        direction TB
        Code["Исходный код"]:::data
        Parser["ast.parse()"]:::lib
        Tree["AST Tree\n(иерархия Node)"]:::data
    end

    subgraph "Наш анализатор"
        direction TB
        
        subgraph "Visitor Pattern"
            Visitor["DataFlowAnalyzer\n(nast.NodeVisitor)"]:::myCode
        end
        
        subgraph "Логика безопасности"
            Rules["База знаний:\nSOURCES, SINKS, SANITIZERS"]:::myCode
            Engine["Taint Engine\n(распространение меток)"]:::myCode
            StateMgr["Class State Memory\n(OOP трекинг)"]:::myCode
        end
    end

    Code --> Parser
    Parser -->|"структура"| Tree
    Tree -->|"управление"| Visitor
    Visitor --> Rules
    Visitor --> Engine
    Visitor --> StateMgr
    
    style Parser stroke-width:4px
    style Visitor stroke-width:4px
    style Engine stroke-width:4px
```

**Рисунок 1.** Исходный код → `ast.parse()` → AST → `DataFlowAnalyzer` (Visitor) → три подсистемы: база знаний (Sources/Sinks/Sanitizers), движок taint-меток, Class State Memory для межпроцедурного трекинга.

---

## ⚙ Taint Propagation Engine — как работает

```mermaid
graph TD
    classDef input fill:#e3f2fd,stroke:#1565c0,stroke-width:2px
    classDef logic fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
    classDef decision fill:#fff9c4,stroke:#fbc02d,stroke-width:2px
    classDef output fill:#ffebee,stroke:#c62828,stroke-width:3px
    classDef storage fill:#f3e5f5,stroke:#7b1fa2,stroke-width:2px

    Start([Вход: AST узел]):::input --> CheckType{Тип узла?}:::decision

    %% Блок 1: Присваивание
    CheckType -- Присваивание --> A1[Присваивание]:::logic
    A1 --> A2{Это Источник?\nrequest, input}:::decision
    A2 -->|Да| A3[Пометить: Tainted]:::logic
    A2 -->|Нет| A4{Это Санитайзер?\nint, escape}:::decision
    A4 -->|Да| A5[Снять Tainted]:::logic
    A4 -->|Нет| A6[Распространить метку]:::logic

    %% Блок 2: Вызов функции
    CheckType -- Вызов --> B1[Вызов функции]:::logic
    B1 --> B2{Опасная функция?\nexecute, system, eval}:::decision
    B2 -->|Да| B3{Аргументы заражены?}:::decision
    B3 -->|Да| B4[УЯЗВИМОСТЬ]:::output
    B3 -->|Нет| B5[Пропустить]:::logic
    B2 -->|Нет| B6[Обычный вызов]:::logic

    %% Блок 3: Атрибут класса
    CheckType -- Атрибут --> C1[Атрибут класса]:::logic
    C1 --> C2{Чтение или Запись?}:::decision
    C2 -->|Запись| C3[Сохранить в Store]:::storage
    C2 -->|Чтение| C4[Восстановить из Store]:::storage

    A3 --> End([Конец]):::input
    A5 --> End
    A6 --> End
    B4 --> End
    B5 --> End
    B6 --> End
    C3 --> End
    C4 --> End
```

**Рисунок 2.** Логика обработки каждого AST-узла: источники помечают данные, санитайзеры снимают метку, опасные вызовы (sinks) проверяют наличие taint, атрибуты классов читаются/пишутся в Class State Memory.

---

## 🔄 Class State Memory — межпроцедурный OOP-трекинг

```mermaid
graph TB
    classDef blue fill:#e3f2fd,stroke:#1565c0,stroke-width:2px
    classDef green fill:#e8f5e9,stroke:#2e7d32,stroke-width:2px
    classDef yellow fill:#fff9c4,stroke:#fbc02d,stroke-width:2px
    classDef red fill:#ffebee,stroke:#c62828,stroke-width:2px

    subgraph METHOD_A[Метод А: Запись]
        A1["self.user = request.args.get('id')"]:::green
        A1 --> A2[("Store: Class State")]:::blue
    end

    subgraph STORAGE[Глобальное хранилище]
        B1[("Dict: MyClass -> user: Tainted")]:::blue
    end

    subgraph METHOD_B[Метод Б: Чтение]
        C1["cursor.execute(self.user)"]:::green
        C1 --> C2{"Проверка Store"}:::yellow
        C2 -->|Найдено| C3["Восстановить Tainted"]:::green
        C3 --> C4["УЯЗВИМОСТЬ!"]:::red
    end

    A2 -.->|Сохранение| B1
    C2 -.->|Чтение| B1
```

**Рисунок 3.** Данные из `request` записываются в `self.user` (Метод А), сохраняются в Class State Memory, затем читаются в другом методе (Метод Б) для SQL-запроса — taint восстанавливается, находится SQL-инъекция.

---

## 🖥 Веб-интерфейс

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Открыть <http://localhost:8000>:

```mermaid
graph TD
    A[Главная\npaste код + кнопки] --> B[Сводка\nпо критичности]
    B --> C[Карточки\nописание, поток, фикс]
    C --> D[Mermaid-графы\nSource → ... → Sink]
    
    style A fill:#e3f2fd,stroke:#1565c0
    style B fill:#fff9c4,stroke:#fbc02d
    style C fill:#ffebee,stroke:#c62828
    style D fill:#e8f5e9,stroke:#2e7d32
```

**UI показывает:**
- **Сводка** — общее число находок + разбивка по severity
- **Карточки** — категория, строка, путь данных, уверенность (95% для taint), рекомендация
- **Mermaid-графы** — интерактивные для каждой taint-уязвимости:

```mermaid
graph LR
    S["Source: request.args.get('id')<br/>L33"] --> V["Tainted: query<br/>L33"]
    V --> K["Sink: cursor.execute<br/>L40"]
    style S fill:#e3f2fd,stroke:#1565c0
    style V fill:#fff9c4,stroke:#fbc02d
    style K fill:#ffebee,stroke:#c62828
```

---

## ⚡ CLI — 4 режима

```bash
# Полный анализ (игнорирует кэш)
python cli.py --full --project . --stats

# Незакоммиченные изменения (git diff HEAD)
python cli.py --working --project . --stats

# Staged-файлы (pre-commit hook)
python cli.py --staged --project . --quiet

# Инкрементальный PR-анализ (vs base)
python cli.py --incremental --base=HEAD~1 --project . --stats

# Один файл
python cli.py --file path/to/file.py
```

| Режим | Кейс | Время |
|-------|------|-------|
| `--full` | Ночной CI, первый запуск | ~0.7 с / 100 файлов |
| `--working` | Локальная разработка | ~0.05 с |
| `--staged` | **pre-commit hook** | < 0.1 с |
| `--incremental` | CI при открытии PR | ~0.1 с |

**Пример вывода:**
```
$ python cli.py --working --project . --stats
[mode] working (uncommitted)
[working] Changed: 1 files
[working] Affected: 1 files

INCREMENTAL STATS
Total .py files: 15
Scanned (affected): 1
From cache: 14
AST cache hits: 14
AST cache misses: 1
Cache hit rate: 93.3%
Time: 0.048s

[result] Total findings: 12
  app/full_vulnerable_app.py: 12 findings
```

---

## 📊 Бенчмарки

### Синтетический проект — 100 Python-файлов

```mermaid
graph LR
    subgraph FULL["--full (полный)"]
        F1[Файлов: 100]
        F2[Кэш: 0]
        F3[Hit rate: 0%]
        F4[Время: 0.681с]
    end
    
    subgraph WORKING["--working (инкремент)"]
        W1[Файлов: 1]
        W2[Кэш: 99]
        W3[Hit rate: 100%]
        W4[Время: 0.089с]
    end
    
    FULL -.->|"7.65x быстрее\nMATCH находок"| WORKING
    
    style FULL fill:#ffebee,stroke:#c62828
    style WORKING fill:#e8f5e9,stroke:#2e7d32
```

| Метрика | `--full` | `--working` | Улучшение |
|---------|:--------:|:-----------:|:---------:|
| Файлов просканировано | 100 | 1 | **в 100 раз меньше** |
| Из кэша | 0 | 99 | — |
| Cache hit rate | 0% | **100%** | — |
| Время | 0.681 с | **0.089 с** | **7.65×** |
| Находок | 100 | 100 | **MATCH** |

> Pre-commit: **0.05 с** — в бюджете 1 секунда.

### Реальный проект: Pygoat (Django, 80 файлов, 34 уязвимости)

```mermaid
graph LR
    classDef green fill:#e8f5e9,stroke:#2e7d32,stroke-width:3px,color:#1b5e20
    classDef orange fill:#fff3e0,stroke:#ef6c00,stroke-width:2px,color:#e65100
    classDef blue fill:#e3f2fd,stroke:#1565c0,stroke-width:2px,color:#0d47a1

    OUR["Наш анализатор\nнаходок: 35\nPrecision: 100%\nRecall: 70.6%\nF1: 82.8%\nData-flow: да\nInter-proc: да\nConfig: 5"]:::green
    BANDIT["Bandit\nнаходок: 65\nPrecision: 66.7%\nRecall: 61.8%\nF1: 64.1%\nData-flow: нет\nInter-proc: нет\nConfig: 0"]:::orange
    SEMGREP["Semgrep OSS\nнаходок: 25\nPrecision: 79.2%\nRecall: 47.1%\nF1: 59.1%\nData-flow: нет\nInter-proc: нет\nConfig: частично"]:::blue

    OUR --- BANDIT --- SEMGREP
```

| Метрика | Наш анализатор | Bandit | Semgrep OSS |
|---------|:-------------:|:------:|:-----------:|
| Всего находок | **35** | 65 | 25 |
| Файлов с находками | 12 | 15 | 10 |
| **Precision** | **100%** | 66.7% | 79.2% |
| **Recall** | **70.6%** | 61.8% | 47.1% |
| **F1** | **82.8%** | 64.1% | 59.1% |
| Пути данных (source→sink) | ✅ | ❌ | ❌ |
| Межпроцедурный (self.*) | ✅ | ❌ | ❌ |
| Data flow через аргументы | ✅ | ❌ | ❌ |
| Config-уязвимости | **5** | 0 | частично |
| Дублирование | ❌ | ❌ | ✅ (5 дублей) |

**Уникальные находки (пропущены Bandit):**
- `introduction/utility.py:35` — Path Traversal через `os.path.join → open`
- `introduction/playground/ssrf/main.py:8` — Path Traversal
- `challenge/management/commands/populate_challenges.py:17` — Path Traversal

Все 35 — **true positive** (ручная верификация). Ложных срабатываний: **0**.

---

## 🔬 Покрытие: 10 классов уязвимостей (CWE)

```mermaid
graph TB
    subgraph CRITICAL["Critical"]
        C1["1. Hardcoded Secrets<br/>CWE-798"]
        C2["2. SQL Injection<br/>CWE-89"]
        C3["3. Command Injection<br/>CWE-78"]
        C4["4. Code Injection (eval)<br/>CWE-94"]
        C5["5. Insecure Deserialization (pickle)<br/>CWE-502"]
        C6["6. YAML Deserialization<br/>CWE-502"]
        C7["7. XSS (reflected)<br/>CWE-79"]
        C8["8. SSRF<br/>CWE-918"]
        C9["9. Path Traversal<br/>CWE-22"]
    end
    
    subgraph MEDIUM["Medium"]
        M1["10. Weak Crypto / Random<br/>MD5, random.randint — CWE-327"]
    end
    
    style CRITICAL fill:#ffebee,stroke:#c62828
    style MEDIUM fill:#fff3e0,stroke:#ef6c00
```

| № | Категория | CWE | Пример Sink |
|---|-----------|-----|-------------|
| 1 | **Хардкод секретов** | CWE-798 | `API_KEY = "sk_..."` |
| 2 | **SQL-инъекция** | CWE-89 | `cursor.execute(f"...")` |
| 3 | **Командная инъекция** | CWE-78 | `os.system(user_input)` |
| 4 | **Инъекция кода (eval)** | CWE-94 | `eval(user_input)` |
| 5 | **Небезопасная десериализация (pickle)** | CWE-502 | `pickle.loads(data)` |
| 6 | **YAML-десериализация** | CWE-502 | `yaml.load(data)` |
| 7 | **XSS (отражённый)** | CWE-79 | `render_template(name=name)` |
| 8 | **SSRF** | CWE-918 | `requests.get(user_url)` |
| 9 | **Path Traversal** | CWE-22 | `open(user_path)` |
| 10 | **Слабая криптография / Random** | CWE-327 | `hashlib.md5()`, `random.randint()` |

Демо-приложение: `samples/vulnerable_app.py` — содержит все 10 типов.

---

## 📁 Структура проекта

```
.
├── app/                          # Ядро
│   ├── analyzer.py               # DataFlowAnalyzer (taint-движок)
│   ├── exporters.py              # JSON / SARIF экспорт
│   ├── main.py                   # FastAPI веб-UI
│   └── incremental/              # Инкрементальный анализ
│       ├── cache.py              # 3-уровневый кэш (AST, результаты, class-state)
│       ├── diff_resolver.py      # git diff → изменённые файлы
│       ├── import_graph.py       # Граф зависимостей модулей
│       └── incremental_analyzer.py  # 4 CLI-режима
├── cli.py                        # Точка входа (argparse)
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .pre-commit-config.yaml       # Pre-commit hook
├── .github/workflows/security.yml # GitHub Actions CI
├── docs/
│   └── diagrams/                 # Mermaid-источники
│       ├── architecture-overview.mmd
│       ├── taint-engine-core.mmd
│       └── class-state-memory.mmd
├── samples/
│   └── vulnerable_app.py         # Демо со всеми 10 типами
├── tests/
│   ├── advantage/                # Тесты vs Bandit/Semgrep
│   ├── semgrep/                  # Скрипты сравнения Semgrep
│   └── with_bandit/              # Артефакты Bandit
├── benchmark/                    # Бенчмарки
│   ├── check_pygoat.py
│   ├── compare.py
│   ├── compare_findings.py
│   ├── show_findings.py
│   └── results/                  # JSON по инструментам
└── .gitignore / .gitattributes
```

---

## 🚀 Быстрый старт

```bash
# 1. Клонировать и установить
git clone https://github.com/Shohruz07/AST_analyzer_PY.git
cd AST_analyzer_PY
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 2. Веб-интерфейс
uvicorn app.main:app --reload
# http://localhost:8000

# 3. CLI-сканирование
python cli.py --full --project /path/to/project --stats

# 4. Pre-commit
pre-commit install
```

### Docker

```bash
docker compose up -d
# UI: http://localhost:8000
```

---

## ⚙ Конфигурация

Правила встроены в `app/analyzer.py`:

- `SOURCES` — точки входа (Flask, Django, stdlib)
- `SINKS` — опасные функции с severity
- `SANITIZERS` — `int()`, `html.escape()`, `shlex.quote()`
- `PATTERNS` — regex-фоллбэки (секреты, слабая криптография)

Расширение: править словари или наследовать `DataFlowAnalyzer`.

---

## 📦 CI/CD

### GitHub Actions (`.github/workflows/security.yml`)

```yaml
- name: Run SAST
  run: |
    python cli.py --incremental --base=${{ github.base_ref }} \
      --project . --output sarif.json --stats
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: sarif.json
```

### Pre-commit (`.pre-commit-config.yaml`)

```yaml
- repo: local
  hooks:
    - id: sast-analyzer
      name: Vulnerability Insight Analyzer
      entry: python cli.py --staged --quiet
      language: system
      types: [python]
      pass_filenames: false
```

---

## 📚 Глоссарий

| Термин | Определение |
|--------|-------------|
| **AST** | Абстрактное синтаксическое дерево |
| **SAST** | Статический анализ безопасности (без исполнения) |
| **Taint-анализ** | Отслеживание данных source → sink |
| **Source** | Вход атакуемых данных (HTTP, файлы) |
| **Sink** | Опасная операция (SQL, OS, eval, deserialize) |
| **Sanitizer** | Снимает taint (`int()`, `html.escape()`) |
| **Class State Memory** | Taint на `self.attr` между методами |
| **Инкрементальный анализ** | Перескан только изменённых + зависимых |
| **Precision** | TP / (TP + FP) — точность |
| **Recall** | TP / (TP + FN) — полнота |
| **SARIF** | Стандарт обмена SAST-результатами |

---

## 🤝 Участие

1. Fork → feature-ветка
2. Тест в `tests/advantage/` или `tests/semgrep/`
3. `python cli.py --full --project . --stats` → **MATCH**
4. PR с описанием

---

## 📄 Лицензия

MIT — см. `LICENSE`.

---

## 📖 Ссылки

- Mermaid-источники: `docs/diagrams/*.mmd`
- Бенчмарки: `benchmark/results/`
- Демо: `samples/vulnerable_app.py`

---

> 
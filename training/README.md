# training — данные обучения модели WAF и готовые модели

Папка с данными, на которых обучается модель WAF агента (open-appsec), и с моделями, которые уже обучены.
Нужна для issue #255 (модель 3-го поколения) и для цикла обучения (`docs/MODEL.md`).

## Что здесь

| Папка | Что |
|---|---|
| `generations/gen-1/` | модель 1-го поколения (добавляется вручную) |
| `generations/gen-2/` | модель 2-го поколения: та, что сейчас в образе агента (`waap.data`) |
| `generations/gen-3/` | модель 3-го поколения: обучается в CI (`training.yml`), кладётся сюда после проверки |

## Реестр полезных нагрузок

Реестра в репозитории нет: он строится из публичных репозиториев на лету, в CI и локально
(`model/payload_registry.py`). Источники (клон `--depth 1` в каталог по выбору):

| Репозиторий | Что берём |
|---|---|
| `swisskyrepo/PayloadsAllTheThings` | нагрузки по классам атаки |
| `swisskyrepo/InternalAllTheThings` | нагрузки из блоков кода документов красной команды |
| `1N3/IntruderPayloads` | нагрузки Burp Suite, списки фаззинга |
| `hak5/usbrubberducky-payloads` | команды HID-скриптов |
| `openappsec/mgm-web-attack-payloads` | нагрузки шаблонов nuclei и их ложные срабатывания |

Сборка:

```bash
python3 model/payload_registry.py --root data --mgm data/mgm-web-attack-payloads --out data/payloads.jsonl
```

В реестре нет:

- комментариев и служебных строк списков (маркеры Burp Suite, строки readme);
- нагрузок короче трёх символов и без букв/цифр (кроме обхода пути `../../` — это атака);
- нагрузок из списков ложных срабатываний mgm (они уже в наборе как легитимные);
- примеров ключей облака (сканер секретов принимает их за настоящие).

Каждая нагрузка уходит как атака в двух формах: `GET ?p=<payload>` и `POST p=<payload>` — так же, как их
отправляет WAF Comparison Project. Файл `payloads.jsonl` читает `model/datasets.py` (`--payloads`).

Что модель видит в реестре (без стенда и агента):

```bash
python3 model/registry-coverage.py --registry training/payload-registry --limit 300
```

## generations

Каждая модель — папка `generations/gen-N/` с:

- `waap.data` — сама модель (её загружают в агента: `WAF → Агент → Модель`);
- `model-card.json` — поколение, версия, лицензия, sha256, источник и статистика модели.

Выпуск модели: цикл обучения в CI (`training.yml`, ветки `training/**` или `[train]` в коммите) проверяет
новую модель на отложенных сайтах и атаках и, если она не хуже, кладёт её в `generations/gen-N/`.
Описание цикла — `docs/MODEL.md`, настройка обучения — `MODEL_TUNING_GUIDE.md`.

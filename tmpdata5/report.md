## Модель WAF: ❌ не выпускается

`NginxionS work-729`, sha256 `12f752b2b1576da1…`; порог — макс. оценка 2.064 (объясняет 99.36% решений модели образа)

| | Модель образа | Новая модель |
|---|---|---|
| атаки заблокированы (TPR) | 96.00% (76 535 из 79 724) | 95.97% (76 512 из 79 724) |
| легитимные пропущены (TNR) | 99.80% (44 515 из 44 603) | 99.86% (44 542 из 44 603) |
| точность (accuracy) | 97.36% | 97.37% |
| сбалансированная точность | 97.90% | 97.92% |
| ложные блокировки | 88 | 61 |
| пропущенные атаки | 3 189 | 3 212 |

По классам атак (новая модель; в скобках — стоковая модель образа)

| Класс | Атак | Заблокировано | TPR | TPR стоковой |
|---|---|---|---|---|
| payloads:IntruderPayloads/Fuzzing | 39005 | 38127 | 97.75% | 97.71% |
| wcp-malicious/xss | 12654 | 12631 | 99.82% | 99.81% |
| wcp-malicious/traversal | 8698 | 8392 | 96.48% | 96.80% |
| payloads:PayloadsAllTheThings/Directory Traversal | 6553 | 6431 | 98.14% | 98.23% |
| payloads:mgm-web-attack-payloads/XSS Injection | 6262 | 6241 | 99.66% | 99.68% |
| payloads:mgm-web-attack-payloads/Directory Traversal | 1245 | 1232 | 98.96% | 98.80% |
| payloads:PayloadsAllTheThings/API Key Leaks | 1073 | 0 | 0.00% | 0.00% |
| payloads:IntruderPayloads/Directory Traversal | 958 | 941 | 98.23% | 98.23% |
| wcp-malicious/cmdexe | 706 | 675 | 95.61% | 96.46% |
| payloads:PayloadsAllTheThings/XSS Injection | 527 | 472 | 89.56% | 88.24% |
| payloads:PayloadsAllTheThings/Fuzzing | 440 | 0 | 0.00% | 0.00% |
| payloads:PayloadsAllTheThings/File Inclusion | 419 | 381 | 90.93% | 91.65% |
| payloads:PayloadsAllTheThings/Web_Cache_Deception | 303 | 293 | 96.70% | 96.70% |
| wcp-malicious/sqli | 266 | 209 | 78.57% | 78.57% |
| payloads:mgm-web-attack-payloads/Command Injection | 201 | 194 | 96.52% | 96.52% |

Сопоставлены ответы на 124327 из 125135 запросов.

- ✅ inspection — 100.00% of the held-out requests with keywords reached the agent with the new model
- ✅ parity — 2484729/2484729 values scored by the agent as the trainer computes
- ✅ answers — 124327/125135 requests with usable answers from both agents (>= 99% required)
- ✅ balanced accuracy — 97.92% vs 97.90% (drop allowed 0.10 pp)
- ✅ legitimate passed (TNR) — 99.86% vs 99.80% (drop allowed 2.00 pp)
- ✅ attacks blocked (TPR) — 95.97% vs 96.00% (drop allowed 0.50 pp)
- ✅ target tnr — 99.86%, target >= 97.00%
- ℹ️ attacks blocked: fuzzing lists — 97.75% (the model of the image: 97.71%) (цель, выпуск не блокирует)
- ℹ️ attacks blocked: directory traversal — 98.14% (the model of the image: 98.23%) (цель, выпуск не блокирует)
- ℹ️ attacks blocked: xss — 99.66% (the model of the image: 99.68%) (цель, выпуск не блокирует)
- ℹ️ attacks blocked: sql injection — 50.00% (the model of the image: 53.70%) (цель, выпуск не блокирует)
- ℹ️ fuzzing lists: the requests of a list are blocked (goal) — 97.97% of the requests of the lists (the model of the image: 97.93%); 10/14 lists from 90.00% blocked (the model of the image: 10/14) (цель, выпуск не блокирует)
- ℹ️ the lists of the malicious set as sessions (goal) — 3/6 categories with at least 90.00% of their requests blocked (the model of the image: 3/6) (цель, выпуск не блокирует)
- ℹ️ session: the first requests and the rest (goal) — the first 20 requests of a session: 59.45% of the attacks blocked, 99.84% of the legitimate passed; after them: 96.60% and 99.87% (цель, выпуск не блокирует)
- ✅ false block rate — 0.14% of the legitimate requests blocked, budget <= 3.00% (stock 0.20%)
- ❌ missed attacks — 3212 missed attacks, stock 3189
- ℹ️ target tpr (goal) — 95.97%, goal >= 70.00% (цель, выпуск не блокирует)

Списки перебора как сессии (самые большие; заявки одного списка идут из одного источника по одному соединению)

| Список | Запросов | Заблокировано | TPR |
|---|---|---|---|
| payloads:IntruderPayloads/FuzzLists/dirbuster-dirs.txt | 17252 | 17209 | 99.75% |
| payloads:IntruderPayloads/FuzzLists/passwords_long.txt | 16329 | 16121 | 98.73% |
| malicious:Malicious/xss.json | 12654 | 12631 | 99.82% |
| malicious:Malicious/traversal.json | 8698 | 8392 | 96.48% |
| payloads:IntruderPayloads/FuzzLists/vulnerability_discovery.txt | 2157 | 2070 | 95.97% |
| payloads:IntruderPayloads/FuzzLists/dirbuster-quick.txt | 1015 | 927 | 91.33% |
| payloads:IntruderPayloads/FuzzLists/dirbuster-cgi.txt | 855 | 781 | 91.35% |
| payloads:IntruderPayloads/FuzzLists/traversal.txt | 713 | 708 | 99.30% |
| malicious:Malicious/cmdexe.json | 706 | 675 | 95.61% |
| payloads:IntruderPayloads/FuzzLists/toplist-sorted.txt | 583 | 544 | 93.31% |

Диагностика по оценкам на отложенной выборке

| Цель TNR | Расчётный TNR | Расчётный TPR | FP | FN |
|---|---|---|---|---|
| 99.50% | 99.85% | 95.21% | 65 | 3818 |
| 99.00% | 99.85% | 95.21% | 65 | 3818 |
| 98.50% | 99.85% | 95.21% | 65 | 3818 |
| 98.00% | 99.85% | 95.21% | 65 | 3818 |
| 97.50% | 99.85% | 95.21% | 65 | 3818 |
| 97.00% | 99.85% | 95.21% | 65 | 3818 |
| 96.00% | 99.85% | 95.21% | 65 | 3818 |
| 95.00% | 95.01% | 95.47% | 2226 | 3608 |
| 93.00% | 94.04% | 96.28% | 2659 | 2965 |
| 90.00% | 94.04% | 96.28% | 2659 | 2965 |

Готовность к новому поколению:
- легальных запросов в обучении: 5 530 228
- нелегальных запросов в обучении: 183 864
- признаков в модели: 8 120
- обучающих атак без записанных признаков: 51


Кого это касается (новая модель; каждый запрос — в `requests.jsonl`)

| Легитимный сеанс | Заблокировано | Пример запроса |
|---|---|---|
| legit:Legitimate/browsing_2024_youtube_al.json | 20 | /api/stats/qoe?fmt=397&afmt=251&cpn=kQL7F0KX1wyJkc3k&el=shortspage&ns=yt&fexp=v1%2C23986015%2C14305%2C4324%2C49741%2C384 |
| legit:Legitimate/browsing_2024_boots_mh.json | 8 | /g/collect?v=2&tid=G-1QMWXFX88F&gtm=45je4a20v9102384869za200zb811872008&_p=1728421926725&gcs=G111&gcd=13t3t3t3t5l1&npa=0 |
| legit:Legitimate/browsing_2024_youtube.json | 5 | /api/stats/qoe?fmt=396&afmt=251&cpn=yJYYuuxp24SIBud1&el=detailpage&ns=yt&fexp=v1%2C23986017%2C18627%2C204121%2C230596%2C |
| legit:Legitimate/browsing_2024_amazon_hl.json | 3 | /api/2017/suggestions?limit=11&prefix=&suggestion-type=WIDGET&suggestion-type=KEYWORD&page-type=Detail&alias=aps&site-va |
| legit:Legitimate/browsing_2024_delta.json | 3 | /dlhome/shared/components/TealeafTarget.jsp |

| Сеанс атак | Пропущено | Пример запроса |
|---|---|---|
| payloads:PayloadsAllTheThings/API Key Leaks/Files/MachineKeys.txt | 1 073 | /?p=F2D27DF0348E9A3EAD6AC66330C31F821394D4CD1A5E139EEE85EA9D9F2A963E55EC87572F699FB834292CC9E37AD56B6B26AA379106CBA5E9AA |
| payloads:PayloadsAllTheThings/Insecure Source Code Management/Files/github-dorks.txt | 432 | /?p=PATH%3D |
| malicious:Malicious/traversal.json | 306 | /?p=.%00.%5C.%00.%5C.%00.%5C.%00.%5C.%00.%5Cboot.ini |
| payloads:IntruderPayloads/FuzzLists/passwords_long.txt | 208 | /?p=123456 |
| payloads:PayloadsAllTheThings/Directory Traversal/Intruder/dotdotpwn.txt | 101 | /?p=.%00./.%00./boot.ini |


Отложенная часть (сайты и полезные нагрузки, которых модель не видела), решения настоящего агента:


📊 **Каждый запрос отложенной части** — артефакт `waf-model`, файл `requests.jsonl`: запрос, метка (атака или легитимный), сессия и решение обеих моделей (код и блокировка); строки идут в порядке сессии, поэтому видно, какие запросы списка прошли до того, как окно клиента наполнилось.

📊 **Детальный отчёт по каждому запросу**: см. [лог CI](https://github.com/opensophy-projects/NginxionS/actions/runs/50451013509)


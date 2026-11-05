# Минимальный настоящий GitHub CI

## CI и MLSC — не одно и то же

CI — это автоматический процесс, который стартует на `push`, `pull_request` или
ручной `workflow_dispatch`. MLSC — это вызываемый внутри CI fail-closed gate:
защищённый staging, проверка подписи/целостности, policy и только после этого
десериализация. CI завершает job с ошибкой, если MLSC не даёт ожидаемый
результат.

```text
GitHub trigger -> checkout -> tests -> MLSC C2 gate -> pass/fail + JSON/Step Summary
                                      |-- E1 correct: accepted and loaded
                                      `-- E2 tampered: rejected before loader
```

Это не training или deployment pipeline: GitHub job не получает AIT archive,
локальный signer key, manual AIT releases или MLflow state. Его модельные пакеты —
синтетические ephemeral CI fixtures только для проверки MLSC gate.

## Что подготовлено

`.github/workflows/ci.yml` выполняется для `push`, `pull_request` и ручного
`workflow_dispatch`. Он:

1. получает только проверяемую ревизию с `persist-credentials: false`;
2. использует Python 3.12;
3. проверяет текущее tracked-дерево на частые секреты, приватные ключи,
   сгенерированные бинарные артефакты и файлы больше 1 MB;
4. устанавливает только hash-pinned binary dependencies из `requirements.lock`;
5. запускает полный `scripts/test`;
6. создаёт временную CI-only key pair, реально подписывает release и вызывает тот же
   MLSC C2 consumer/gate, что и локальные демо, проверяя
   E1 legitimate, E2 model replacement, E5 missing signature и E7 signed wrong
   dataset provenance в C2;
7. подтверждает ожидаемые outcome/reason, `loader_called` и удаление временного
   каталога с ключами;
8. создаёт canonical JSON report во временном каталоге runner, печатает его SHA-256 и
   добавляет таблицу expected/observed и полный canonical JSON в сворачиваемый блок
   GitHub Step Summary. Report не содержит key material и не загружается как отдельный
   artifact; сохранённый в summary JSON позволяет независимо пересчитать опубликованный hash.

Workflow не получает repository secrets, не использует production/local trust,
не загружает artifacts и имеет только `contents: read`. Используется
`pull_request`, а не `pull_request_target`. Официальные `actions/checkout` и
`actions/setup-python` закреплены полными commit SHA, как рекомендует GitHub:
<https://docs.github.com/en/actions/reference/security/secure-use>.

## Фактический hosted run

Приватный repository: <https://github.com/lapisUbi/mlsc-lab>. Default branch —
`feature/linux-cli-live-demo`; push сохранил историю. Последний проверенный hosted
run [`41790149703`](https://github.com/lapisUbi/mlsc-lab/actions/runs/41790149703)
на commit `5bec28251d901449494a79142f1a1654d30c5c07` завершился `success` за
2 мин 34 с. Успешны publication audit, hash-pinned install, `scripts/test`
(248 passed, 1 optional environment-dependent test skipped) и ephemeral-key
admission demo E1/E2/E5/E7. Production/local trust и repository secrets в run
не использовались.

Текущая локальная доработка с canonical JSON report и Step Summary не отправлена
в GitHub и поэтому пока не проверена hosted runner. До отдельного разрешения на
push подтверждаются только её локальные тесты; обучение AIT и deployment в CI не
добавлялись.

## Локальная проверка перед первой загрузкой

```sh
python3.12 scripts/publication-audit
python3.12 scripts/publication-audit --history
scripts/bootstrap
scripts/test
.venv/bin/python scripts/ci-security-demo \
  --report /tmp/mlsc-admission-report.json \
  --github-summary /tmp/mlsc-step-summary.md
```

`scripts/publication-audit` не печатает найденные значения. Это узкий
fail-closed preflight текущего tracked tree, а не замена GitHub secret scanning,
специализированного scanner и ручного review.

Локальный `--history` дополнительно перечисляет полные деревья каждого commit,
достижимого из всех Git refs, и читает содержимое каждого уникального blob один
раз. Поэтому старое чувствительное имя не теряется при rename того же blob.
Дополнительно проверяются blob-объекты, достижимые напрямую из refs/tags вне
commit-деревьев. Каждый путь классифицируется как `source`, `documentation` или
`test_fixture`, не печатает совпавшее значение, считает credential-like
совпадения blocker, а личные абсолютные пути — advisory. В GitHub Actions
используется проверка текущей checkout-ревизии; полный history scan выполняется
локально до первой публикации, поскольку CI checkout намеренно имеет
`fetch-depth: 1`.

Числа файлов/blob намеренно не фиксируются в документации: актуальные значения
печатает сама команда для проверяемой ревизии. На последней локальной проверке
блокирующих совпадений не найдено; предупреждения об абсолютных `/home/...`
путях относятся к документации, историческому генератору evidence и тестовой
фикстуре, а не credential-значениям. Это не является доказательством отсутствия
всех возможных секретов. Сканер отдельно проверяет legacy и scoped
OpenAI-подобные формы `sk-`, `sk-proj-`, `sk-svcacct-`, `sk-admin-`, включая
URL-safe символы `-` и `_`; тесты используют только синтетические значения и
подтверждают, что совпавшее значение не попадает в вывод.

Имена `.env` и `.env.*` блокируются независимо от содержимого. Узкие исключения
разрешены только для `.env.example`, `.env.sample` и `.env.template`; они всё
равно проходят content scan. Credential assignments проверяются как с кавычками,
так и без них, включая prefixed имена вроде `db_password`; quoted assignments
внутри строк исходного кода проверяются отдельным правилом.

Отдельная инвентаризация игнорируемой локальной области обнаружила семь
лабораторных `private.pem` только внутри `.local/keys/`; все имеют mode `0600` и
не входят в publishable tree. `.env` и credential-named файлов в достижимой
Git-истории нет; единственный исторический `.pem` — разрешённый публичный
`trust/public.pem`. Большие наборы, wheels, releases и raw evidence находятся в
игнорируемых каталогах и не являются кандидатами на Git-публикацию.

## Что показал аудит публикации

На проверенной ревизии:

- committed private keys, credential tokens, datasets, archives, `.skops`,
  pickle, SQLite и другие сгенерированные бинарные артефакты не найдены;
- самый большой blob в истории меньше 53 KB, Git object store меньше 2 MB;
- `.local/`, `data/`, `build/`, `artifacts/`, generated policy и raw results
  игнорируются;
- `crypto.py` генерирует ключи во время запуска; ключевой материал в исходнике
  не хранится;
- tracked `trust/public.pem` является только публичным проверочным ключом;
- файл лицензии для собственного исходного кода отсутствует;
- Git author metadata содержит персональные имя/email;
- старые commits документации содержат абсолютные локальные пути пользователя.

Последние два пункта остаются в Git-истории даже после исправления HEAD. История
не переписывалась. Владелец явно выбрал private repository с сохранением этой
metadata. Перед любой будущей публичной публикацией всё ещё нужен отдельный
sanitised export или явно принятое решение раскрыть исторические пути и author
email.

Добавление open-source лицензии — отдельное юридическое решение владельца; CI
не выбирает лицензию автоматически.

В `requirements.lock` зафиксировано 118 установленных Python distributions.
Локальная metadata-проверка не нашла стандартное поле/Classifier лицензии у 62
из них; это не означает отсутствие лицензии, но означает, что перед
перераспределением wheels или сборкой публичного дистрибутива нужен отдельный
SBOM/license review по upstream-источникам. Текущий Git-план публикует lock-файл,
а не сами wheels. Auto MPG документирован как CC BY 4.0; AIT-LDS данные в Git не
включены, а условия/citation записаны отдельно в workflow-документации.

## Точные ограничения

- Проверен один GitHub-hosted push run на Ubuntu 24.04; это не доказывает работу
  на других hosted images или будущих версиях зависимостей.
- Repository приватный; публичная публикация не выполнялась.
- CI демонстрирует integrity/admission, но не доказывает безопасность весов и
  не обнаруживает dishonest trusted builder.
- Ubuntu runner проверяет Linux/Python 3.12 путь; Fedora desktop UI, Docker и
  большие внешние datasets в минимальный CI намеренно не входят.
- `--history` охватывает объекты, достижимые из текущих Git refs (`--all`), но не
  гарантирует проверку недостижимых/dangling objects, удалённых внешних refs,
  содержимого архивов и бинарных форматов. Это regex/preflight, а не
  доказательство отсутствия любого секрета; перед публикацией всё ещё нужны
  GitHub secret scanning и ручной review.

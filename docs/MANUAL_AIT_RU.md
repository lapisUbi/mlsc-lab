# Ручной AIT workflow без Continuous Training

Основной проект не содержит scheduler, timer, фонового переобучения или
автоматической доставки. AIT запускается только явной командой пользователя.

По умолчанию UI показывает **реальный GitHub Actions CI-first pipeline**:
`code-and-mlsc-gate → train-sign-admit-publish` внутри одного hosted run и SHA.
Зависимость `needs: code-and-mlsc-gate` запрещает обучение до успешного CI gate.
Запуск workflow из UI пока не включён: интерфейс делает только read-only GET,
не выполняет push, workflow_dispatch, rerun, скачивание модели или deployment.

Режим **локальная демонстрация без GitHub CI** выбирается явно и отдельно.
Он не включается автоматически при отказе GitHub и не считается hosted pipeline.
Недоступный GitHub, неудачный CI или старый успешный run не разрешают обучение
в основном режиме. Авторизованный запрос `POST /api/start {"action":"run"}`
получает `409 GITHUB_DISPATCH_NOT_ENABLED` и не запускает local runner.

## Наглядный запуск

Предпосылки: official AIT archive и `acquisition.json` должны находиться в
`data/external/ait-lds-v2.1/`, а хотя бы один `./mlsc workflow` должен быть
успешно завершён. Ручной AIT-путь повторно использует закрытый учебный ключ этого
локального workflow; он не генерирует новый credential и не публикует ключ.

```sh
cd /home/lapis/Documents/Universität/Diploma/mlsc-lab
./mlsc ait-ui
```

Откройте `http://127.0.0.1:8769/`. Сервер работает только на loopback и только
пока команда запущена. При открытии страницы обучение не начинается.
Для локального демо явно выберите второй режим и подтвердите запуск.
Кнопка локального запуска выполняет реальные стадии:

1. проверка official AIT archive/acquisition и существующей manual test keypair;
2. подготовка воспроизводимой выборки DNS logs;
3. обучение LogisticRegression с нуля;
4. обучение MLPClassifier с нуля;
5. отдельная оценка качества на group-separated holdout;
6. сборка package;
7. подпись ранее созданным учебным ключом последнего manual workflow;
8. создание точной consumer policy;
9. MLSC C2 admission до загрузки;
10. один запрос к принятой модели;
11. E2 post-signature substitution и E7 signed wrong dataset policy control, затем E1/E2/E7 × C0/C1/C2 без загрузки;
12. запись двух training runs в локальный MLflow.

Для каждой начатой стадии UI показывает фактические UTC timestamps и измеренную
продолжительность. Для текущей стадии показывается только прошедшее wall time —
проценты и ETA не придумываются. Для старых runs без timeline отображается
«нет данных».

Те же действия без браузера:

```sh
./mlsc ait-run
./mlsc ait-predict
./mlsc ait-history
```

`ait-predict` заново выполняет C2 для последнего ручного release и только затем
делает один запрос. Кнопка prediction в локальном режиме UI делает то же самое. Остановка UI —
`Ctrl+C`; фоновой службы после этого нет.

## Что показывает GitHub-панель

Используется установленный `gh` и его существующая авторизация. Токен не
извлекается приложением, не отдаётся браузеру и не хранится в UI. API endpoints
ограничены `github.com/lapisUbi/mlsc-lab`, только GET. Таймаут и размер ответа
ограничены, чтение выполняется в фоне с TTL 20 секунд, один refresh одновременно.
401, 403, 404, timeout и rate limit показываются как ошибки доступа/чтения,
а не как успешный CI или как failure самого workflow. При ошибке старые данные
остаются только с явной пометкой stale и временем последнего успешного чтения.

Показываются реальные workflows, последние runs, их SHA и attempt, status и
conclusion, jobs/steps выбранного run, timestamps и metadata artifacts.
Приоритет выбранного run — последний AIT release, иначе последний CI.
Ограниченная страница истории не считается полной. SHA из GitHub сопоставляется
с локальным HEAD; dirty working tree отдельно помечается как не проверенная
этим commit. После изменения кода нужен перезапуск UI.

GitHub AIT build объединяет download/train/sign/C2 в один step. UI не дробит
его на выдуманные удалённые стадии. Модельные метрики, security matrix и
предсказания из local demo не выдаются за результаты hosted run. Artifact
metadata не означает, что пакет скачан, независимо доверен или допущен C2.

Для выполнения hosted pipeline ещё нужны:
1. восстановленный доступ `gh` к private repository и Actions;
2. отдельное разрешение на commit/push конкретной проверенной ревизии;
3. отдельное разрешение на ручной `ait-release.yml` dispatch нужной ветки/SHA
   с учётом GitHub Actions minutes, artifact storage и скачивания AIT (~498 MiB);
4. подтверждение фактического run/SHA, обоих jobs и опубликованного artifact.

Read-only backend также содержит отдельную свежую exact-SHA проверку CI,
но она не подменяет hosted workflow независимым локальным запуском и не
разрешает dispatch. Успешный мониторный кэш не является разрешением запуска.

## Что измеряется

Quality metrics (`accuracy`, `precision_attack`, `recall_attack`, `f1_attack`,
confusion matrix) относятся только к фиксированному holdout. MLSC outcome —
отдельный security admission result; хорошая метрика не заменяет подпись/policy.

AIT-LDS — синтетический enterprise testbed. Sample seed `20261103`, по 5000 строк
каждого класса; split — `GroupShuffleSplit`, seed `4242`, overlap групп и отдельно
пересчитанных domain hashes должен быть 0. Обе модели каждый раз обучаются с
нуля; warm-start отсутствует. При неизменных данных/seeds одинаковые метрики —
ожидаемая воспроизводимость, а не улучшение нового поколения.

## CI и ручной GitHub release — отдельные точки

GitHub CI не запускает этот AIT workflow. Он использует ephemeral synthetic
fixtures и реальный MLSC C2 gate, чтобы принять корректный package и отклонить
E2/E5/E7. Локальные AIT data, test keypair, MLflow и generated releases в CI не
передаются. CI — процесс автоматизации проверок; MLSC — вызываемый им gate.

Новый `.github/workflows/ait-release.yml` также не запускает этот локальный
UI/workflow. Это отдельный, только ручно запускаемый в GitHub
release-pipeline: code gate → official AIT → обучение обоих
классификаторов → quality gate → подпись → C2 → artifact. Ни timer, ни
deployment, ни связи с local MLflow в нём нет. Полная граница и статус
hosted-проверки описаны в [GITHUB_CI_RU.md](GITHUB_CI_RU.md).

## Ограничения

- данные не поступают непрерывно, drift trigger отсутствует;
- нет Registry, KMS, production deployment, HA или внешнего alerting;
- подпись доказывает целостность и доверенный signer, но не добросовестность
  подписанных весов;
- локальный test key не является production credential и не публикуется.


## Карточки E/C и очистка экрана

Кнопка «Сравнить C0/C1/C2 без загрузки» проверяет последний ручной AIT release
(E1) и его сохранённые контрольные копии E2/E7. Это реальные вызовы gate с
`verify_only=True`, не таблица ожидаемых результатов. Для каждой комбинации UI
показывает outcome, точную причину, `loader_called`, snapshot SHA-256 и длительность.
JSON evidence сохраняется отдельно в `results/manual-ait/security-check-*/matrix.json`.
Если контрольной копии нет, комбинация показывается как «не проверено», без
выдуманного результата. Старые manifests не переписываются.

C0 проверяет staging/формат, но не подпись и policy. C1 дополнительно проверяет
подпись. C2 также проверяет consumer policy. Поэтому ожидается, что E2 проходит
C0, но отклоняется C1/C2, а E7 проходит C0/C1 и отклоняется C2. Эти исследовательские
допуски **не разрешают загрузку**: вся матрица работает verify-only. Обычный
прогноз по-прежнему загружает модель только после успешного C2. Его факт вызова
загрузчика показан отдельно от матрицы. Полный workflow также сохраняет матрицу.

«Очистить текущий экран» убирает только job/result/events из памяти UI. API
отклоняет очистку, если идёт workflow, prediction или сравнение, и не позволяет
устаревшему запросу очистить более новый результат. История, evidence, модели,
данные, latest pointers и ключи не удаляются. Повторная очистка безопасна.

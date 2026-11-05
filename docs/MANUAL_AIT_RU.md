# Ручной AIT workflow без Continuous Training

Основной проект не содержит scheduler, timer, фонового переобучения или
автоматической доставки. AIT запускается только явной командой пользователя.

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
пока команда запущена. При открытии страницы обучение не начинается. Кнопка
полного запуска выполняет реальные стадии:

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
11. E2 post-signature substitution и E7 signed wrong dataset policy control;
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
делает один запрос. Кнопка prediction в UI делает то же самое. Остановка UI —
`Ctrl+C`; фоновой службы после этого нет.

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

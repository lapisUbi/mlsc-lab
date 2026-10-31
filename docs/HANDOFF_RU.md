# Передача исправленного стенда

## Проверенная точка

Измеряемый код:
`d8e3c37a45dfd62618ce41dfddeb505665a5e2b0`, tree SHA-256
`8b39e40b215733fd493bb11199a54529de6bf8c0e5a780f75282986496132027`.
Локально на Fedora выполнен fresh final suite: 167 тестов, включая доступный Podman cleanup test.
Formal E1–E11 дал 78/78, 0 infrastructure failures.
Исправленный MEASURE дал 540/540 строк, позиционный баланс 10/10/10 и 0/30 false
rejections с per-model denominators 15/10/5. Docker/Compose для этой точной ревизии
не запускались; старые container evidence относятся к другой source identity.

## Два workflow

### Пересборка поведения из исходников

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.lock
.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
./scripts/test
./scripts/demo
```

Эти команды требуют новую test keypair и отдельно provisioned public trust. Новая
venv, установка и новые ключи в текущей стадии не выполнялись; same-host archive
verification не является clean-machine rebuild.

### Проверка архивированных exact releases

Из корня распакованного комплекта, в уже совместимом окружении:

```sh
PYTHONPATH=source-measured/src python -m mlsc_lab run --release evidence/releases/E1 \
  --public-key source-measured/trust/public.pem --policy evidence/policy/formal-current.json \
  --request source-measured/configs/request.json --staging verify-staging/E1
```

Ожидания: E1 exit 0/ALLOWED, E2 exit 2/SIGNATURE_OR_INTEGRITY_INVALID,
E7 exit 2/POLICY_DATASET. В handoff-кандидате эти три команды фактически дали
`0/2/2`; E1 вызвал loader, E2/E7 — нет. Проверка использовала host execution context
с UID 1000, root-owned `/` и `/tmp`; точный context snapshot входит в evidence.
Отдельный sandbox context отображал `/` и `/tmp` как UID 65534, поэтому это не
заявляется как идентичное sandbox-воспроизведение. Подробности —
[STAGING_CONTEXT_RU.md](STAGING_CONTEXT_RU.md).

## Состав и ограничения

Комплект содержит два Git-снимка (`source-measured` и final validation/documentation checkpoint),
Git bundle, текущие raw test/formal/MEASURE данные, CSV/SVG/HTML reports, подписанные
E1/E2/E7 и measurement releases, public trust, policy, CHECKPOINT и SHA-256 manifest.
Private key, `.venv`, `.local`, wheelhouse, `.env`, caches и unrelated files исключены.

Финальный путь:
`/home/lapis/Documents/Universität/Diploma/mlsc-lab-handoff-d8e3c37-closure-final-v2.tar.gz`;
SHA-256 хранится в соседнем `.sha256`. Сборка проверяет 209 manifest entries,
распаковку, каждый хеш, отсутствие лишних файлов, unsafe tar members, запрещённых
путей и PEM private-key markers. Это negative scan заданных признаков, не универсальный
поиск любых возможных секретов.

Same-host проверка не равна второй машине. Новая venv/test keys, exact-revision
Docker/Compose, cross-machine reproduction и полный SCA 59 зависимостей остаются
отдельными ручными действиями в [MANUAL_ACTIONS_RU.md](MANUAL_ACTIONS_RU.md).
Старые `mlsc-lab-handoff-50304cd-final.tar.gz` и
`mlsc-lab-handoff-d8e3c37-reviewed.tar.gz`, а также первый `closure-final` сохранены
без перезаписи. Они содержат подтверждённые измерения, но предшествуют последней
регрессии missing formal status и полному suite из 167 тестов.

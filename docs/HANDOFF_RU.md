# Передача стенда

## Проверенная точка

Измеряемый код: `50304cd497d264a4af3d209dc7f4b0582c277726`.
Локально на Fedora выполнены 153 теста; один реальный Podman cleanup test
целенаправленно исключён. Formal E1–E11 дал 78/78. MEASURE дал 540/540 строк и
0/30 false rejections. Docker/Compose для этой точной ревизии не запускались;
старые Docker evidence относятся к другим source identities.

## Два разных workflow

### Пересборка поведения из исходников

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes --only-binary=:all: -r requirements.lock
.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
./scripts/test
./scripts/demo
```

Новый независимый consumer требует новую test keypair и отдельно provisioned
public trust. Эти действия в текущем HANDOFF не выполнялись: создание новых ключей
и новой venv требует отдельного согласования. Команды выше документированы, но не
являются заявлением о clean-machine воспроизведении.

### Проверка архивированных точных релизов

В комплект входят подписанные E1/E2/E7 releases, исходный публичный ключ и policy,
но не private key. Их можно проверить существующим совместимым окружением:

```sh
PYTHONPATH=source-measured/src python -m mlsc_lab run --release evidence/releases/E1 \
  --public-key source-measured/trust/public.pem --policy evidence/policy/formal-current.json \
  --request source-measured/configs/request.json --staging verify-staging/E1
```

Ожидания: E1 exit 0/ALLOWED, E2 exit 2/SIGNATURE_OR_INTEGRITY_INVALID,
E7 exit 2/POLICY_DATASET. Этот exact-release workflow проверяется при сборке
комплекта без генерации или ротации ключа.

Фактическая same-host проверка дала именно `0/2/2`; E1 вызвал loader, E2/E7 — нет.
Исходник был извлечён из exact commit без `.git`, поэтому runtime source честно
записал `code_commit=null, dirty=true`, а training provenance релизов не менялась.
Первая попытка staging под `/tmp` сохранена как infrastructure failure: sandbox
отображал владельца `/` и `/tmp` как UID 65534 при UID процесса 1000, что нарушало
строгую проверку protected ancestors. Исторический успех с private staging в
проектном `.local` относится к другому execution context, но старый evidence не
сохранил достаточные сведения об ownership `/` в том контексте. Поэтому одной
сменой пути он не объясняется и не считается полным воспроизведением этого отказа.

## Ограничения передачи

Same-host extraction и hash verification не равны проверке на другом компьютере.
Новая venv, свежие test keys и Docker требуют отдельного разрешения. Private key,
`.venv`, `.env`, caches и личные браузерные/учётные данные в архив не включаются.

Итоговый путь: `/home/lapis/Documents/Universität/Diploma/mlsc-lab-handoff-50304cd-final.tar.gz`.
Внутренний manifest содержит 205 файлов. Проверены распаковка, все SHA-256,
полная Git bundle history и отсутствие `private.pem`, `.env`, `.venv`, pyc/cache
и PEM private-key material. SHA-256 самого архива хранится в соседнем `.sha256`.

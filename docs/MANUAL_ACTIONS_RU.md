# Ручные действия

Локальная лаборатория и OCI-задания через rootless Podman выполнены. Следующее действие нужно **только для дополнительной проверки именно Docker Engine**; оно не блокирует локальную работу.

| Поле | Значение |
|---|---|
| ID | MAN-D01 |
| Наблюдаемый блокер | Системный Docker socket недоступен пользователю; Docker Desktop CLI запущен, но Engine socket пока недоступен. Rootless Podman доступен и прошёл E1/E2/E7. |
| Машина | Этот пользовательский Linux-компьютер, графическая сессия пользователя lapis |
| Действие | Открыть Docker Desktop и завершить требуемый приложением запуск Engine. Не менять права socket или системные группы ради лаборатории. |
| Точная проверка | `docker --context desktop-linux info` |
| Продолжение | `cd /home/lapis/Documents/Universität/Diploma/mlsc-lab` затем `DOCKER_CONTEXT=desktop-linux ./scripts/demo-compose` |
| Ожидаемый результат | JSON `status=verified`, `engine=docker`; E1 ALLOWED, E2 SIGNATURE_OR_INTEGRITY_INVALID, E7 POLICY_DATASET; mount_restrictions_verified=true |
| Затронутые результаты | Только проверка выполнения в Docker; локальные logs/tests и успешный Podman run уже сохранены |
| Как возобновить | После доступности Engine повторить указанную команду; затем `./scripts/document-evidence`. Новые evidence directories сохранят старые. |

`compose.yaml` проверен командой `docker compose config`; именно `compose up/run` отдельно не выполнялся. Последовательный runner использует create/start/inspect и ждёт окончания каждого задания. Это ограничение проверки, а не требование делегировать пользователю рутинную работу.

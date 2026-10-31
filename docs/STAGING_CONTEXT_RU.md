# Контексты проверки staging

Исторический архив содержал неудачную попытку под `/tmp` и успешные результаты
`0/2/2` в проектном `.local`, но не сохранил достаточный снимок ownership обоих
execution contexts. Поэтому старый успех не считается объяснённым одной сменой пути.

31 октября 2026 выполнены две read-only проверки одной и той же командой:

```sh
id
stat -c '%n uid=%u gid=%g mode=%a' / /tmp /home \
  /home/lapis/Documents/Universität/Diploma/mlsc-lab \
  /home/lapis/Documents/Universität/Diploma/mlsc-lab/.local
```

В sandbox context процесс имел UID/GID 1000/1000, но `/`, `/tmp` и `/home`
отображались владельцем UID/GID 65534/65534. Это приводит к
`UNPROTECTED_STAGING_ANCESTOR`, потому что корень не принадлежит root или consumer.

В явно разрешённом host execution context тот же процесс имел UID/GID 1000/1000 и
SELinux context `unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`; `/`, `/tmp`
и `/home` принадлежали root (UID/GID 0/0), а project и `.local` — lapis
(UID/GID 1000/1000). Это объясняет, почему строгая ancestor-проверка может дать
разный результат без изменения кода.

Новая handoff-проверка должна сохранять команду, context label, UID/GID и stat до
каждого E1/E2/E7 запуска. Same-host host-context успех не является second-machine
или sandbox-context воспроизведением.

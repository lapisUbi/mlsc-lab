# Собственный код и сторонние зависимости

Собственный пакет проекта — `mlsc-lab 0.1.0`. Собственный вклад: admission gate,
consumer-owned policy, descriptor-relative staging, orchestration C0/C1/C2,
сценарный/измерительный runner, классификация исходов и evidence/reporting.
Проект не реализует собственные алгоритмы ML или криптографические примитивы.

| Назначение | Сторонний компонент |
|---|---|
| EC P-256 key generation и PEM | `cryptography 50.0.2` |
| Подпись/проверка payload | CLI `model-signing 1.1.1` и его Sigstore stack |
| Сериализация, type audit, load | `skops 0.16.0` |
| LogisticRegression, MLP, scaler, split, synthetic data | `scikit-learn 1.9.1` |
| Численные массивы | `numpy 2.5.4`, далее SciPy и другие зависимости |
| JSON Schema | `jsonschema 4.26.0` |
| Тесты | `pytest 9.1.1` |
| Markdown → HTML | `markdown-it-py 4.2.0` |
| Установка/сборка | `pip 26.2.1`, `setuptools 84.0.0`, `wheel 0.48.0` |

`requirements.lock` содержит 59 точных версий и 59 SHA-256; его SHA-256 —
`db98361e9b3491f86ce2149835105493841f624b0c546687f265027ac1b45587`.
Это фиксирует выбранные байты, но не доказывает их безопасность.

## Локально сверенные wheel-файлы

Ниже SHA-256 локальных pure-Python wheel-файлов совпал с SHA-256 конкретного файла
на официальной странице PyPI указанной версии:

| Файл | SHA-256 |
|---|---|
| `model_signing-1.1.1-py3-none-any.whl` | `98eeb28bad960d7a3728045d0d3e424afcaba1740792c6d31a6afbc269bf28e7` |
| `jsonschema-4.26.0-py3-none-any.whl` | `d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce` |
| `pytest-9.1.1-py3-none-any.whl` | `37a86b45efb9a47a61a36449063e8e18d0cab3161329fc099eb21783169c4f0c` |
| `pip-26.2.1-py3-none-any.whl` | `71138adf1f4ca900cdb7d289c21b7494329f2332b6d85f0e1c42108c0384ed3e` |
| `wheel-0.48.0-py3-none-any.whl` | `3217dcc807155e45db462d7ef2431f5ddda0d7273b700d05a67b271ceb1287ab` |
| `markdown_it_py-4.2.0-py3-none-any.whl` | `9f7ebbcd14fe59494226453aed97c1070d83f8d24b6fc3a3bcf9a38092641c4a` |
| `setuptools-84.0.0-py3-none-any.whl` | `51a52592b3b99e102b609654876bd65f19f999935166d1352678931132b0c670` |

Для `model-signing 1.1.1` PyPI указывает Sigstore/model-transparency GitHub Actions
attestation для release commit `49285522a7dfe1ae6ae51f9db2b183029727325a`, но
attestation здесь криптографически заново не проверялась. Metadata пакета содержит
`Development Status :: 3 - Alpha`; это существенное ограничение зрелости.

## Ограниченный advisory review

Внешний read-only review проверил отдельные известные advisories: используемые
`skops 0.16.0`, `cryptography 50.0.2`, `sigstore 4.5.0`, `requests 2.34.2` и
`urllib3 2.8.0` находятся выше указанных fixed versions для рассмотренных
GHSA. Это не полный SCA всех 59 зависимостей, не проверка отсутствия будущих CVE,
не анализ транзитивного кода и не доказательство отсутствия malware. Для
`markdown-it-py 4.2.0` и `setuptools 84.0.0` PyPI provenance/Trusted Publishing
не указаны; из этого нельзя выводить ни компрометацию, ни безопасность.

Полная проверка advisories, происхождения всех platform-specific wheels и политика
обновления lock с регрессионными тестами остаются отдельной внешней задачей.

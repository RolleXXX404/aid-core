# Security policy

[English](SECURITY.md) · [Русский](SECURITY.ru.md)

AID is experimental software. The security policy describes how to report suspected vulnerabilities; it is not a security certification or a promise that every subsystem is production-ready.

## Reporting a vulnerability

**Do not open a public issue for a suspected vulnerability.** Report it privately through the repository's GitHub **Security → Report a vulnerability** flow (private vulnerability reporting).

Please include, where possible:

- affected component (`kernel`, `aid-boot`, ACPI-to-DT bridge, an EL0 program, or `aidctl`) and the commit/version;
- reproduction steps, exact `cargo aidctl run ...` parameters, fuzz seed (`AID_FUZZ_SEED`), relevant input artifact, and sanitized logs;
- the security impact and assumed attacker capability (for example, EL0-to-kernel, malicious device/firmware input, or denial of service);
- any known mitigations or constraints.

Do not attach secrets, private keys, credentials, or personal data.

## Response targets

The project's current policy targets:

- acknowledgement within **7 days**;
- initial triage and severity assessment within **30 days**;
- fix and coordinated disclosure within **90 days**, where feasible. If the issue requires more time, the timeline is discussed with the reporter.

These are response targets, not a guarantee that every vulnerability can be fixed within those periods. The reporter is credited publicly unless they ask not to be.

After a fix, the project aims to analyse the root cause and add a regression check (test, init check, integration case, or fuzz target) that would detect the same class of failure earlier.

## Supported versions

Before the first release, only the `main` branch is supported. Include the exact commit when reporting an issue.

## Scope and threat model

The architecture document describes the trust boundaries and threat model. Among the inputs treated as untrusted are EL0 programs, devices and DMA-capable queues, firmware tables/device trees, boot-volume files, and boot packages. See [AID-Kernel-Design.md](AID-Kernel-Design.md).

---

# Политика безопасности

AID — экспериментальное программное обеспечение. Эта политика описывает порядок сообщения о предполагаемых уязвимостях; она не является сертификатом безопасности и не означает, что каждая подсистема готова к промышленному использованию.

## Как сообщить об уязвимости

**Не открывайте публичную задачу для предполагаемой уязвимости.** Сообщите о ней приватно через GitHub **Security → Report a vulnerability** (private vulnerability reporting) этого репозитория.

По возможности приложите:

- затронутый компонент (`kernel`, `aid-boot`, мост ACPI-to-DT, программа EL0 или `aidctl`) и версию/коммит;
- шаги воспроизведения, точные параметры `cargo aidctl run ...`, seed фаззера (`AID_FUZZ_SEED`), относящийся к проблеме входной файл и очищенные журналы;
- влияние на безопасность и предполагаемые полномочия атакующего (например, EL0-to-kernel, вредоносный ввод устройства/прошивки или отказ в обслуживании);
- известные обходные меры и ограничения.

Не прикладывайте секреты, приватные ключи, пароли, токены или персональные данные.

## Целевые сроки ответа

Текущая политика проекта предусматривает:

- подтверждение получения в течение **7 дней**;
- первичный разбор и оценку серьёзности в течение **30 дней**;
- исправление и согласованное раскрытие в течение **90 дней**, если это возможно. Если требуется больше времени, срок обсуждается с сообщившим.

Это целевые сроки ответа, а не гарантия, что любая уязвимость будет исправлена в указанные периоды. Мы публично благодарим сообщившего, если он не попросит об обратном.

После исправления проект стремится разобрать первопричину и добавить регрессионную проверку (тест, проверку init, интеграционный кейс или фаззер), которая раньше обнаруживала бы тот же класс ошибок.

## Поддерживаемые версии

До первого выпуска поддерживается только ветка `main`. При сообщении проблемы указывайте точный коммит.

## Область и модель угроз

Границы доверия и модель угроз описаны в [AID-Kernel-Design.md](AID-Kernel-Design.md). Среди недоверенных входов — программы EL0, устройства и очереди с DMA, таблицы прошивки и device tree, файлы загрузочного тома и загрузочные пакеты.

# PsychoPassport Engine — Research MVP v0.1.0

## 1. Что такое PsychoPassport Engine
PsychoPassport Engine — это локальный исследовательский инструмент для **неклинического** описательного анализа коммуникативных, речевых и аргументативных паттернов в переписках и устных сообщениях с обязательной опорой на дословные цитаты (`evidence_msgs`) и проверкой методологической применимости.

## 2. Основные функции
- Детерминированный разбор экспортов Telegram Desktop (`HTML` и `JSON`) с восстановлением `joined`-сообщений и отделением пересланных/сервисных записей.
- Локальный режим анализа одиночных сообщений и явных текстовых файлов (`LOCAL_MANUAL_ANALYSIS`).
- Офлайн-транскрибация голосовых сообщений и аудиодорожек видеофайлов на базе `faster-whisper` и `PyAV` без отправки данных во внешние API.
- Раздельный учёт 7 коммуникативных каналов (`DIRECT_TEXT_CHAT`, `HUMAN_AUTHORED_AI_PROMPTS`, `USER_CONFIRMED_AUDIO_SPEECH`, `UNVERIFIED_AUDIO_SPEECH`, `VIDEO_TRANSCRIBED_SPEECH`, `FORWARDED_EXTERNAL_CONTENT`, `COPIED_AI_RESPONSES`).
- Генерация структурированных отчётов с полным дословным рендерингом цитат, проверкой bare-ID (`assert_no_bare_ids_in_reports`) и матрицей прослеживаемости.

## 3. Поддерживаемые форматы
- Текст: Telegram Desktop `messages*.html`, `result.json`, обычные `.txt`-файлы.
- Аудио: `.ogg`, `.oga`, `.m4a`, `.mp3`, `.wav`, `.flac`, `.opus`.
- Видео (звуковая дорожка): `.mp4`, `.webm`, `.mov`, `.mkv`, `.avi` (анимированные стикеры `sticker*.webm` автоматически исключаются).
- Изображения/фото и OCR: в текущем Research MVP **не обрабатываются** (`NOT_PROCESSED`).

## 4. Требования к окружению
- Python 3.11+ (проверено на Python 3.14.4 на Windows).
- Git с поддержкой локальных хуков (`.githooks`).
- Для офлайн-STT (опционально): `faster-whisper`, `ctranslate2`, `av` (PyAV со встроенными кодеками FFmpeg), `onnxruntime`, `numpy`.

## 5. Инструкция по установке
```bash
git clone https://github.com/indexdeny/proff.git
cd proff
python -m venv .venv_stt
# Активируйте виртуальное окружение и установите зависимости STT (для аудио/видео):
pip install faster-whisper
```

## 6. Запуск локального анализа
Для быстрого локального анализа синтетического или пользовательского текста:
```bash
python project_state/tools/run_text_pilot.py --mode local_manual --text "Пример синтетического сообщения для проверки анализа."
```
Все входные приватные архивы размещаются исключительно в локальных git-ignored каталогах и никогда не коммитятся в Git.

## 7. Настройка STT
Модуль `pipeline/transcription/offline_stt.py` работает строго с `local_files_only=True` и `HF_HUB_OFFLINE=1`. Во время транскрибации сетевые запросы заблокированы.

## 8. Откуда пользователь получает модели и каталог литературы
- **Веса Whisper:** пользователь самостоятельно загружает совместимую CTranslate2-модель (например, `Systran/faster-whisper-small` с Hugging Face) в локальный git-ignored каталог `outputs/staging/stt_models/faster-whisper-small/`. Права на веса моделей принадлежат их соответствующим авторам/поставщикам.
- **Научный каталог литературы:** для полного синтеза паспортов пользователь подключает собственный проверенный YAML-каталог (`id`, `block`, `src`, `type`, `validity`, `role`) по пути `inputs/reference_library/originals/grok/02_VERIFIED_LITERATURE_CATALOG.yaml` (не включён в публичный релиз).

## 9. Формат результатов
Результаты сохраняются локально в `outputs/staging/` в виде Markdown-отчётов и JSON-манифестов (`CORPUS_ANALYTICS.json`, `STT_COVERAGE.json`, `VIDEO_STT_COVERAGE.json`, `CHANNEL_METRICS.json`, `EVIDENCE_RENDERING_AUDIT.json`).

## 10. Научные ограничения
- Инструмент **не ставит** медицинских или психиатрических диагнозов.
- **Не измеряет** IQ (`IQ_STATUS: NOT_MEASURED`), EQ (`EQ_STATUS: NOT_MEASURED`), классический темперамент или акцентуации по переписке.
- **Не определяет** ложь (`deception_signal: "unverified"`) и не использует псевдонаучные методики (SCAN, физиогномика, распознавание эмоций по лицу/голосу).
- Психометрические модели Big Five / HEXACO имеют ограничение применимости в соцсетях/чатах (`r ≈ 0.3–0.4`).

## 11. Конфиденциальность и локальная обработка
Вся обработка переписок, аудио и видео выполняется строго локально. В `.gitignore` и `.githooks` заблокирована отправка сырых экспортов, транскриптов, паспортов и секретов в Git.

## 12. Ограничения текущего Research MVP
- Проект находится в исследовательской фазе (`PH-07: IN_PROGRESS`, `PH-08: NOT_STARTED`, `production_methods_activated = 0`).
- Автоматическое распознавание речи (ASR) имеет статус `AUTOMATED_NOT_HUMAN_VERIFIED` до ручной проверки пользователем.
- Обработка изображений и OCR не реализованы (`NOT_PROCESSED`).

## 13. Как сообщить об ошибке
Откройте Issue в репозитории `https://github.com/indexdeny/proff/issues` с описанием шагов воспроизведения на **синтетических** данных (никогда не прикладывайте реальные личные переписки или транскрипты).

## 14. Как внести изменения через Pull Request
1. Создайте ветку от `main`.
2. Убедитесь, что все изменения используют только синтетические фикстуры в `tests/`.
3. Запустите тесты и откройте Pull Request в `main`.

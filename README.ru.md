# ShipGuard (Русская версия)

> 📣 **Telegram-канал автора:** [@bizqx](https://t.me/bizqx) — новые инструменты, разборы и обновления проекта!

**Локальный аудит проекта перед публикацией на GitHub: поиск утекших ключей, ошибок безопасности, «AI-слопа» и проверка готовности к запуску.**

Работает на **чистом Python 3.9+ без единой внешней зависимости** и сразу включает:
1. **Локальный Web UI с Drag & Drop** (`http://127.0.0.1:4310`) — открывается пустым и чистым, можно просто перетащить папку с проектом в браузер или вставить путь.
2. **CLI-сканер** (оценка от 0 до 100 и грейд `A+..F`).
3. **Safe Auto-Fix** — безопасно создаёт `.gitignore`, `.env.example` (только имена переменных, без значений!) и `LICENSE`.
4. **MCP-сервер + Agent Skill** — подключается к Claude Code, Cursor, Codex и Antigravity.

---

## Как протестировать прямо сейчас

Откройте терминал в папке `shipguard` и выполните:

```bash
# 1. Запустить чистый Web UI в браузере (перетащите туда любую папку с проектом!)
python -m shipguard ui

# 2. Или сразу открыть Web UI с указанным путём
python -m shipguard ui C:\path\to\your-project

# 3. Проверить проект прямо в терминале
python -m shipguard scan C:\path\to\your-project

# 4. Автоматически исправить базовые проблемы (.gitignore, .env.example, LICENSE)
python -m shipguard fix C:\path\to\your-project

# 5. Запустить автотесты самого ShipGuard
python -m unittest discover -s tests -v
```

---

## Что именно проверяет ShipGuard

- **Секреты (`secrets`)**: захардкоженные токены (OpenAI, Anthropic, Google/Gemini, AWS, GitHub, Stripe, Slack), приватные ключи, пароли в URL баз данных, `.env` вне `.gitignore`. Секреты в отчёте всегда маскируются.
- **Уязвимости (`security`)**: `eval`/`exec`, `shell=True` / `child_process.exec`, SQL-интерполяция, `innerHTML` / `dangerouslySetInnerHTML`, отключённый TLS (`verify=False`), небезопасный `pickle`/`yaml.load`, `CORS *`, `DEBUG=True`.
- **Anti-Slop и гигиена (`anti_slop`, `hygiene`)**: тестовые заглушки для ключей, `TODO`/`FIXME`, захардкоженный `localhost`, `<img>` без `alt`, крупные бинарные файлы.
- **Готовность к запуску (`launch`)**: наличие и качество `README.md` (инструкция + визуал), `LICENSE`, `.gitignore`, `.env.example`, мета-тегов и OpenGraph для красивого превью ссылки в соцсетях.

---

## Подключение как MCP-сервер (для Claude Code / Cursor / Antigravity)

```json
{
  "mcpServers": {
    "shipguard": {
      "command": "python",
      "args": ["-m", "shipguard", "mcp"]
    }
  }
}
```

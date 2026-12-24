# NoBanClaude 1.0

![Claude](https://img.shields.io/badge/Claude-Desktop%20%26%20Code-D97757?style=for-the-badge&logo=claude&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=for-the-badge)
![Telegram](https://img.shields.io/badge/Telegram-@melesovcrmp-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)

Небольшой скрипт для Windows. Смотрит за VPN и закрывает Claude, если VPN пропал — чтобы аккаунт не улетел в бан, когда запустил Claude через VPN, забыл про него, а VPN отключился.

Сам VPN не поднимает, только следит и закрывает Claude.

## Что нужно

- Windows 10 или 11
- Python 3.8+
- Claude Desktop или Claude Code
- VPN в режиме VPN/TUN: Happ, Hiddify, Incy или стандартное подключение Windows

Ставить ничего не нужно, всё на встроенных модулях Python.

## Запуск

Скачать `noban.py` и в терминале:

```bash
python noban.py
```

Или клоном:

```bash
git clone https://github.com/imelesov/NoBanClaude.git
cd NoBanClaude
python noban.py
```

Дальше скрипт сам спросит:

1. Что защищаем — `1` Claude Desktop или `2` Claude Code.
2. Найдёт программу сам. Если не найдёт — попросит указать путь вручную.
3. `y` — запускать защиту, `n` — выйти.

Окно не закрывай, можно свернуть. Остановить — Ctrl+C.

<img width="1108" height="700" alt="image" src="https://github.com/user-attachments/assets/1103f6c4-1b7c-4bda-8527-b18ef46157b5" />


## Что делает

- Раз в полсекунды проверяет, активен ли VPN.
- VPN пропал — сразу закрывает Claude.
- VPN выключен, а Claude открыли — закроет сразу при запуске.
- VPN вернулся — напишет, что можно запускать Claude заново. Перезапускать скрипт не нужно.
- Если Claude уже был открыт до старта защиты — предупредит красным.

## Что важно

Нужен режим VPN/TUN, а не «системный прокси». В режиме прокси скрипт VPN не увидит (подскажет жёлтым), да и Claude Code через него не ходит.

## Связь

Telegram: [@melesov](https://t.me/melesov)

by melesov

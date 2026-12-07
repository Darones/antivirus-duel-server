# antivirus-duel-server

Node-сервер: WebSocket-комнаты «Антивируса», статистика игр (Postgres или `events.jsonl`)
и проверка покупок Пикабу. Обслуживает и «Танковый Рубеж» (`C:\myGames\tanks-vk`)
через `/stats/event`.

Запуск: `node server.js` (или `npm start`).

## Переменные окружения

| Переменная | Назначение |
| --- | --- |
| `PORT` | Порт HTTP/WS, по умолчанию `3000` |
| `DATABASE_URL` | Postgres для статистики и журналов покупок. Без него статистика пишется в `events.jsonl`, а журнал покупок живёт в памяти процесса |
| `VK_APP_SECRET` | Подпись VK для «Антивируса» |
| `VK_APP_SECRET_TANKS` | Подпись VK для Танков |
| `OK_APP_SECRET` | Подпись OK для «Антивируса» |
| `OK_APP_SECRET_TANKS` | Подпись OK для Танков |
| `PIKABU_SECRET` | Секрет приложения «Антивирус» в кабинете Пикабу (HS256 для `signedData`) |
| `PIKABU_SECRET_TANKS` | Секрет приложения «Танковый Рубеж» в кабинете Пикабу (HS256 для `signedData`) |

Секреты задаются только на сервере (переменные окружения панели RelaxDev), в код и в браузер не попадают.
Если секрет не задан, соответствующий маршрут покупок отвечает
`503 {"success":false,"error":"pikabu_auth_not_configured"}`.

## Покупки Пикабу

- `POST /api/pikabu/purchase` — «Антивирус», секрет `PIKABU_SECRET`, журнал `pikabu_purchases`.
- `POST /api/pikabu/tanks/purchase` — «Танковый Рубеж», секрет `PIKABU_SECRET_TANKS`, журнал `pikabu_purchases_tanks`
  (товары: `tanks_coins_small`, `tanks_coins_medium`, `tanks_coins_large`, `tanks_remove_ads`).

Тело запроса: `{"signedData": "<JWT HS256 от Пикабу>"}`. Ответ при успехе:
`{"success":true,"duplicate":false,"productId":"…","purchaseId":"…","playerId":"…","isConsumable":true,"isTestPurchase":false}`.
Начисление товара делает игра после успешного ответа; повторная отправка того же
`purchaseId` возвращает `success:true` с `duplicate:true` и ничего не начисляет повторно.

Ошибки: `503 pikabu_auth_not_configured` (нет секрета), `401 invalid_pikabu_auth`
(пустой/битый/просроченный JWT), `400 invalid_pikabu_purchase` (нет полей),
`400 unknown_product` (товар не из allowlist).

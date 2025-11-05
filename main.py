from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import hashlib
import hmac
import os

app = FastAPI()

# CORS для работы с фронтендом
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class TelegramAuth(BaseModel):
    initData: str

def verify_telegram_data(init_data: str, bot_token: str) -> bool:
    """
    Проверяем подпись данных от Telegram
    """
    try:
        # Парсим данные
        data_pairs = init_data.split('&')
        data_dict = {}
        
        for pair in data_pairs:
            key, value = pair.split('=')
            data_dict[key] = value
        
        # Получаем хэш из данных
        received_hash = data_dict.get('hash', '')
        
        # Создаем data-check-string
        check_pairs = []
        for key in sorted(data_dict.keys()):
            if key != 'hash':
                check_pairs.append(f"{key}={data_dict[key]}")
        check_string = "\n".join(check_pairs)
        
        # Создаем секретный ключ
        secret_key = hmac.new(
            b"WebAppData", 
            bot_token.encode(), 
            hashlib.sha256
        ).digest()
        
        # Вычисляем хэш
        computed_hash = hmac.new(
            secret_key, 
            check_string.encode(), 
            hashlib.sha256
        ).hexdigest()
        
        return computed_hash == received_hash
        
    except Exception:
        return False

@app.post("/auth/telegram")
async def telegram_auth(auth_data: TelegramAuth):
    """
    Эндпоинт для проверки данных Telegram
    """
    bot_token = os.getenv("BOT_TOKEN", "YOUR_BOT_TOKEN_HERE")
    
    if not verify_telegram_data(auth_data.initData, bot_token):
        raise HTTPException(status_code=401, detail="Invalid Telegram data")
    
    # Парсим данные пользователя
    from urllib.parse import unquote
    init_data = unquote(auth_data.initData)
    
    user_data = {}
    for pair in init_data.split('&'):
        if 'user=' in pair:
            import json
            user_json = pair.split('user=')[1]
            user_data = json.loads(user_json)
            break
    
    return {
        "status": "success",
        "user": {
            "id": user_data.get('id'),
            "first_name": user_data.get('first_name'),
            "last_name": user_data.get('last_name'),
            "username": user_data.get('username'),
            "photo_url": user_data.get('photo_url')
        }
    }

@app.get("/")
async def root():
    return {"message": "Telegram Casino Backend"}

# Для продакшена
if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
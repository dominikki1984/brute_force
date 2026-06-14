# System ograniczania liczby prób logowania (brute force)

Projekt demonstracyjny z przedmiotu **Bezpieczeństwo aplikacji internetowych**.

## Cel

Celem projektu jest implementacja mechanizmu ochrony przed atakami brute force na formularz logowania. System zlicza nieudane próby dla kombinacji adres IP + login, a po przekroczeniu limitu blokuje dalsze logowanie na określony czas.

## Struktura

- `backend/` - aplikacja FastAPI, logika blokady, testy automatyczne
- `frontend/` - panel demonstracyjny React
- `docs/` - opis projektu i wypełniona formatka
- `attachments/` - logi testów, konfiguracja, zrzuty ekranów
- `Prezentacja_wyników.pptx` - prezentacja wyników

## Szybkie uruchomienie

Backend:

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

Konto testowe: `admin / Admin123!`.

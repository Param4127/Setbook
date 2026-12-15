# Setbook

Paper workout logbooks can get lost. Setbook keeps each user's schedule and workout history in a local SQLite journal. Back up journal.sqlite privately to protect your records.

Create an account, set a training goal, choose days on a four-week calendar and record warm-ups, sets, reps, loads, rest and cool-downs. Reopen a session from History to edit it. English and Hindi, large text and dark mode are available.

## Setup

Use Python 3.11 or newer and a modern browser. The backend uses Python http.server and SQLite. The frontend uses HTML, CSS and vanilla JavaScript. No package installation is required.

From the project directory run `python3 app.py` and open http://127.0.0.1:8766. Stop with Ctrl+C. The database is created automatically. Use this development server locally only.

The exercise picker loads Free Exercise DB from GitHub on demand and has a built-in offline list.

The workout page requests live Open-Meteo data only after city search or location selection. The selected coordinates are sent to Open-Meteo. Override the local port with SETBOOK_PORT if needed.

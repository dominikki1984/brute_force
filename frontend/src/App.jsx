import { useEffect, useState } from 'react'

const API_URL = 'http://127.0.0.1:8000/api'

export default function App() {
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [message, setMessage] = useState('Wpisz hasło. Poprawne konto demo: admin / Admin123!')
  const [events, setEvents] = useState([])
  const [status, setStatus] = useState([])
  const [loading, setLoading] = useState(false)

  async function refreshSecurityData() {
    const [eventsRes, statusRes] = await Promise.all([
      fetch(`${API_URL}/security/events`),
      fetch(`${API_URL}/security/status`),
    ])
    setEvents((await eventsRes.json()).events)
    setStatus((await statusRes.json()).status)
  }

  useEffect(() => {
    refreshSecurityData()
    const interval = setInterval(refreshSecurityData, 1500)
    return () => clearInterval(interval)
  }, [])

  async function submitLogin(event) {
    event.preventDefault()
    setLoading(true)
    try {
      const response = await fetch(`${API_URL}/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      })
      const data = await response.json()
      if (response.ok) {
        setMessage(`✅ ${data.message}`)
      } else {
        const detail = data.detail || {}
        setMessage(`⚠️ ${detail.message || 'Błąd logowania'}`)
      }
    } catch {
      setMessage('Nie można połączyć się z backendem FastAPI.')
    } finally {
      setPassword('')
      setLoading(false)
      refreshSecurityData()
    }
  }

  async function resetDemo() {
    await fetch(`${API_URL}/security/reset`, { method: 'POST' })
    setMessage('Stan demonstracyjny został wyczyszczony.')
    refreshSecurityData()
  }

  return (
    <main className="app-shell">
      <section className="hero">
        <div>
          <p className="eyebrow">Bezpieczeństwo aplikacji internetowych</p>
          <h1>System ograniczania liczby prób logowania</h1>
          <p>Demo wykrywa ataki brute force, zlicza nieudane próby dla pary IP + login i blokuje logowanie po przekroczeniu limitu.</p>
        </div>
        <button onClick={resetDemo}>Reset demo</button>
      </section>

      <section className="grid">
        <form className="card login-card" onSubmit={submitLogin}>
          <h2>Panel logowania</h2>
          <label>Login
            <input value={username} onChange={e => setUsername(e.target.value)} />
          </label>
          <label>Hasło
            <input type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder="wpisz hasło" />
          </label>
          <button type="submit" disabled={loading}>{loading ? 'Sprawdzanie...' : 'Zaloguj'}</button>
          <p className="message">{message}</p>
        </form>

        <section className="card">
          <h2>Aktualny status blokad</h2>
          {status.length === 0 && <p className="muted">Brak aktywnych liczników.</p>}
          {status.map((item, index) => (
            <div key={index} className={item.locked ? 'status locked' : 'status'}>
              <strong>{item.username}</strong>
              <span>IP: {item.ip_address}</span>
              <span>Próby: {item.failed_count}/5</span>
              <span>{item.locked ? `Blokada do: ${new Date(item.locked_until).toLocaleTimeString()}` : 'Brak blokady'}</span>
            </div>
          ))}
        </section>
      </section>

      <section className="card logs-card">
        <h2>Logi bezpieczeństwa</h2>
        <div className="logs">
          {events.length === 0 && <p className="muted">Brak logów.</p>}
          {events.map((event, index) => (
            <div key={index} className="log-row">
              <span>{new Date(event.timestamp).toLocaleTimeString()}</span>
              <strong>{event.event_type}</strong>
              <span>{event.username}@{event.ip_address}</span>
              <span>{event.message}</span>
            </div>
          ))}
        </div>
      </section>
    </main>
  )
}

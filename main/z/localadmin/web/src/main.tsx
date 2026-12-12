import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { Toaster } from 'sonner'
import App from './App'
import '@/styles/index.css'

const savedTheme = typeof window !== 'undefined' ? window.localStorage.getItem('rocket-theme') : null
document.documentElement.classList.toggle('dark', savedTheme !== 'light')

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <BrowserRouter>
      <App />
      <Toaster richColors position="top-center" />
    </BrowserRouter>
  </React.StrictMode>,
)

import React from 'react'
import {createRoot} from 'react-dom/client'
import DashboardApp from './DashboardApp'
import './professional.css'
import './case-workflow.css'
const savedTheme=localStorage.getItem('xhnids-theme')
const initialTheme=savedTheme==='dark'||savedTheme==='light'?savedTheme:window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'
document.documentElement.dataset.theme=initialTheme
document.documentElement.style.colorScheme=initialTheme
createRoot(document.getElementById('root')!).render(<React.StrictMode><DashboardApp/></React.StrictMode>)

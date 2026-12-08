import {createContext,useContext,useEffect,useMemo,useState,type ReactNode} from 'react'
type Theme='light'|'dark'
const ThemeContext=createContext<{theme:Theme;setTheme:(theme:Theme)=>void}|null>(null)
export function ThemeProvider({children}:{children:ReactNode}){
 const [theme,setTheme]=useState<Theme>(()=>{const stored=localStorage.getItem('security-platform-theme');return stored==='light'||stored==='dark'?stored:(window.matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light')})
 useEffect(()=>{document.documentElement.classList.toggle('dark',theme==='dark');localStorage.setItem('security-platform-theme',theme)},[theme])
 const value=useMemo(()=>({theme,setTheme}),[theme])
 return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
}
export function useTheme(){const value=useContext(ThemeContext);if(!value)throw new Error('ThemeProvider missing');return value}

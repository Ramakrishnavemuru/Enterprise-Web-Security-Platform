import {useEffect,useState} from 'react'
import {NavLink,Outlet,useLocation,useNavigate} from 'react-router-dom'
import {Activity,FileText,FolderKanban,LayoutDashboard,LogOut,Menu,Moon,Plus,Settings2,ShieldCheck,Sun,Target,TriangleAlert,X} from 'lucide-react'
import {api,post,token} from '../services/api'
import {useLoad} from '../hooks/useLoad'
import {useTheme} from '../components/ThemeProvider'
import {Button} from '../components/ui'
import type {User} from '../types'
const links=[
 {to:'/',label:'Overview',icon:LayoutDashboard,end:true},
 {to:'/projects',label:'Projects',icon:FolderKanban},
 {to:'/targets',label:'Targets',icon:Target},
 {to:'/scans/new',label:'New scan',icon:Plus},
 {to:'/scans',label:'Scan history',icon:Activity,end:true},
 {to:'/findings',label:'Findings',icon:TriangleAlert},
 {to:'/reports',label:'Reports',icon:FileText},
 {to:'/settings',label:'Settings',icon:Settings2}
]
function pageName(path:string){if(path==='/')return 'Overview';if(path.includes('/scan')&&path.includes('/targets/'))return 'New scan';if(path.startsWith('/scans/new'))return 'New scan';if(path.startsWith('/scans/'))return 'Scan monitoring';if(path.startsWith('/projects/'))return 'Project workspace';if(path.startsWith('/findings/'))return 'Finding review';return links.find(x=>x.to!=='/'&&path.startsWith(x.to))?.label||'Workspace'}
export default function AppLayout(){
 const nav=useNavigate(),location=useLocation(),[mobile,setMobile]=useState(false),[loggingOut,setLoggingOut]=useState(false)
 const {theme,setTheme}=useTheme(),profile=useLoad(()=>api<User>('/users/me'),[])
 useEffect(()=>{setMobile(false)},[location.pathname])
 useEffect(()=>{const expired=()=>nav('/login',{replace:true});window.addEventListener('session-expired',expired);return()=>window.removeEventListener('session-expired',expired)},[nav])
 async function logout(){setLoggingOut(true);try{await post('/auth/logout')}catch{/* local session is cleared even if API is unavailable */}finally{token.clear();nav('/login',{replace:true});setLoggingOut(false)}}
 const sidebar=<><div className="flex h-20 items-center justify-between border-b border-line px-5"><NavLink to="/" className="flex items-center gap-3 text-text"><span className="flex h-10 w-10 items-center justify-center rounded-xl bg-accent text-white dark:text-slate-950"><ShieldCheck size={23}/></span><span className="leading-tight"><strong className="block text-[15px] font-extrabold tracking-tight">Sentinel</strong><span className="block text-[10px] font-semibold uppercase tracking-[.15em] text-muted">Security workspace</span></span></NavLink><button aria-label="Close navigation" className="md:hidden" onClick={()=>setMobile(false)}><X size={20}/></button></div><nav aria-label="Primary navigation" className="flex-1 space-y-1 px-3 py-5"><p className="mb-3 px-3 text-[10px] font-bold uppercase tracking-[.18em] text-muted">Workspace</p>{links.map(({to,label,icon:Icon,end})=><NavLink key={to} to={to} end={end} className={({isActive})=>`nav-link ${isActive?'active':''}`}><Icon size={18} aria-hidden="true"/>{label}</NavLink>)}</nav><div className="border-t border-line p-3"><div className="mb-3 flex items-center gap-3 rounded-lg bg-inset p-3"><div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-accent-soft text-sm font-bold text-accent">{(profile.data?.display_name||profile.data?.email||'A').slice(0,1).toUpperCase()}</div><div className="min-w-0"><p className="truncate text-xs font-semibold">{profile.data?.display_name||profile.data?.email||'Analyst'}</p><p className="text-[11px] capitalize text-muted">{profile.data?.role||'Account'}</p></div></div><Button variant="ghost" size="sm" icon={LogOut} onClick={logout} loading={loggingOut} className="w-full justify-start">Sign out</Button></div></>
 return <div className="min-h-screen bg-canvas"><aside className="fixed inset-y-0 left-0 z-40 hidden w-64 flex-col border-r border-line bg-panel md:flex">{sidebar}</aside>{mobile&&<><div className="fixed inset-0 z-40 bg-slate-950/60 md:hidden" onClick={()=>setMobile(false)}/><aside className="fixed inset-y-0 left-0 z-50 flex w-64 flex-col border-r border-line bg-panel md:hidden">{sidebar}</aside></>}<div className="md:pl-64"><header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-line bg-panel/95 px-4 backdrop-blur sm:px-7"><div className="flex items-center gap-3"><button aria-label="Open navigation" className="rounded-lg p-2 text-muted hover:bg-inset md:hidden" onClick={()=>setMobile(true)}><Menu size={21}/></button><div><span className="text-xs text-muted">Workspace / </span><span className="text-sm font-semibold">{pageName(location.pathname)}</span></div></div><div className="flex items-center gap-2"><button className="app-focus rounded-lg p-2 text-muted hover:bg-inset" aria-label={theme==='dark'?'Switch to light mode':'Switch to dark mode'} onClick={()=>setTheme(theme==='dark'?'light':'dark')}>{theme==='dark'?<Sun size={19}/>:<Moon size={19}/>}</button><span className="hidden h-7 w-px bg-line sm:block"/><span className="hidden text-xs font-medium text-muted sm:block">Authorized testing only</span></div></header><main className="mx-auto max-w-[1440px] px-4 py-7 sm:px-7 lg:px-9"><Outlet/></main><footer className="mx-auto max-w-[1440px] px-4 pb-7 text-xs text-muted sm:px-7 lg:px-9">Sentinel · Local authorized security testing workspace</footer></div></div>
}

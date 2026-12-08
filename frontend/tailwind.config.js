export default {
  content: ['./index.html','./src/**/*.{ts,tsx}'], darkMode: 'class',
  theme: { extend: {
    colors: {canvas:'var(--canvas)',panel:'var(--panel)',inset:'var(--inset)',text:'var(--text)',muted:'var(--muted)',line:'var(--line)',accent:'var(--accent)','accent-soft':'var(--accent-soft)',danger:'var(--danger)',success:'var(--success)',warning:'var(--warning)'},
    boxShadow:{panel:'0 2px 16px rgba(14,35,54,.055)'},fontFamily:{sans:['ui-sans-serif','system-ui','sans-serif']}
  }},plugins:[]
}

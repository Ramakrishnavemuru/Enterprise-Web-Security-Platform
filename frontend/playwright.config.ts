import {defineConfig} from '@playwright/test'
import {randomBytes} from 'node:crypto'
import {fileURLToPath} from 'node:url'
import {dirname,resolve} from 'node:path'
const frontend=dirname(fileURLToPath(import.meta.url))
const backend=resolve(frontend,'../backend')
export default defineConfig({
 testDir:'./e2e',timeout:90000,retries:0,reporter:'list',use:{baseURL:'http://127.0.0.1:5174',headless:true,trace:'retain-on-failure'},
 webServer:[
  {command:'sh -c "PYTHONPATH=. .venv/bin/python -m alembic upgrade head && .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8100"',cwd:backend,url:'http://127.0.0.1:8100/api/v1/health',reuseExistingServer:false,timeout:60000,env:{DATABASE_URL:'sqlite:///./phase3_e2e.db',JWT_SECRET:randomBytes(48).toString('hex'),CORS_ORIGINS:'http://127.0.0.1:5174',LAB_PORTS:'8766'}},
  {command:'./.venv/bin/python -m uvicorn tests.lab_app:app --host 127.0.0.1 --port 8766',cwd:backend,url:'http://127.0.0.1:8766/',reuseExistingServer:false,timeout:30000},
  {command:'npm run dev -- --port 5174 --strictPort',cwd:frontend,url:'http://127.0.0.1:5174/login',reuseExistingServer:false,timeout:60000,env:{VITE_API_URL:'http://127.0.0.1:8100/api/v1'}}
 ]
})

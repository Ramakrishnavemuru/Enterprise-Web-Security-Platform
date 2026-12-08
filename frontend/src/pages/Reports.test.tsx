import {expect,it,vi} from 'vitest'
import {fireEvent,render,screen,waitFor} from '@testing-library/react'
import {MemoryRouter} from 'react-router-dom'
import Reports from './Reports'
import {api,post} from '../services/api'
vi.mock('../services/api',()=>({api:vi.fn(),post:vi.fn(),apiBlob:vi.fn()}))
it('uses project scans and selected statuses to generate a report',async()=>{
 vi.mocked(api).mockImplementation(async(path:string)=>{
  if(path.startsWith('/projects/p1/scans'))return [{id:'s1',target_id:'t1',status:'completed',created_at:'2026-11-03T00:00:00Z'}] as never
  if(path.startsWith('/projects'))return [{id:'p1',name:'Local lab'}] as never
  if(path.startsWith('/reports'))return [] as never
  throw new Error(`Unexpected endpoint: ${path}`)
 })
 vi.mocked(post).mockResolvedValue({id:'r1',summary:{findings:2}} as never)
 render(<MemoryRouter initialEntries={['/reports?project=p1&scan=s1']}><Reports/></MemoryRouter>)
 await screen.findByRole('option',{name:/s1 · completed/})
 fireEvent.change(screen.getByRole('textbox',{name:'Report title'}),{target:{value:'Lab findings'}})
 fireEvent.click(screen.getByRole('checkbox',{name:/false positive/i}))
 fireEvent.click(screen.getByRole('button',{name:'Generate PDF'}))
 await waitFor(()=>expect(post).toHaveBeenCalledWith('/reports',expect.objectContaining({project_id:'p1',scan_id:'s1',title:'Lab findings',finding_statuses:expect.not.arrayContaining(['false_positive'])})))
 await screen.findByText('Report generated with 2 findings.')
})

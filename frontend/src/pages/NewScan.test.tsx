import {expect,it,vi} from 'vitest'
import {fireEvent,render,screen,waitFor} from '@testing-library/react'
import {MemoryRouter,Route,Routes} from 'react-router-dom'
import NewScan from './NewScan'
import {api,post} from '../services/api'
vi.mock('../services/api',()=>({api:vi.fn(),post:vi.fn()}))
it('submits explicit scope and bounded modules',async()=>{
 vi.mocked(api).mockImplementation(async (path:string)=>{if(path.startsWith('/projects'))return [{id:'project-1',name:'Lab'}] as never;if(path.startsWith('/targets'))return [{id:'target-1',project_id:'project-1',url:'http://127.0.0.1:8765/',permitted_hosts:['127.0.0.1'],permitted_ports:[8765],permitted_paths:['/'],authorization_acknowledged:true}] as never;return {nmap_installed:true,defaults:{max_requests:20,max_concurrency:2,requests_per_second:2,request_timeout:5,nmap_timeout:30,max_response_bytes:65536},limits:{}} as never})
 vi.mocked(post).mockResolvedValue({id:'scan-1'} as never)
 render(<MemoryRouter initialEntries={['/targets/target-1/scan']}><Routes><Route path="/targets/:id/scan" element={<NewScan/>}/><Route path="/scans/:id" element={<p>Scan created</p>}/></Routes></MemoryRouter>)
 await screen.findByText(/Hosts: 127.0.0.1/)
 fireEvent.click(screen.getByLabelText(/Nmap reconnaissance/))
 fireEvent.click(screen.getByRole('button',{name:'Add probe'}))
 fireEvent.change(screen.getByPlaceholderText('/reflect'),{target:{value:'/reflect'}})
 fireEvent.change(screen.getByPlaceholderText('q'),{target:{value:'q'}})
 fireEvent.click(screen.getByRole('button',{name:'Start scan'}))
 await waitFor(()=>expect(post).toHaveBeenCalledWith('/targets/target-1/scans',expect.objectContaining({nmap:true,permitted_ports:[8765],probes:[{path:'/reflect',parameter:'q',kind:'xss_reflection'}],auth_tests:null})))
 await screen.findByText('Scan created')
})

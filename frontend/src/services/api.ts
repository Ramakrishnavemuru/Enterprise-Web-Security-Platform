const base=import.meta.env.VITE_API_URL||'http://127.0.0.1:8000/api/v1'
export const token={get:()=>sessionStorage.getItem('token'),set:(value:string)=>sessionStorage.setItem('token',value),clear:()=>sessionStorage.removeItem('token')}
function message(detail:unknown){if(typeof detail==='string')return detail;if(Array.isArray(detail))return detail.map(x=>x?.msg||'Invalid input').join('; ');return 'Request failed'}
async function request(path:string,init:RequestInit={}){
 const current=token.get();let response:Response
 try{response=await fetch(`${base}${path}`,{...init,headers:{...(init.body&&typeof init.body==='string'?{'Content-Type':'application/json'}:{}),...(current?{Authorization:`Bearer ${current}`}:{}) ,...init.headers}})}catch{throw new Error('Cannot reach the API. Check that the backend is running.')}
 if(response.status===401&&current){token.clear();window.dispatchEvent(new Event('session-expired'))}
 if(!response.ok){const body=await response.json().catch(()=>({detail:response.statusText}));throw new Error(message(body.detail))}
 return response
}
export async function api<T>(path:string,init:RequestInit={}):Promise<T>{return (await request(path,init)).json() as Promise<T>}
export async function apiBlob(path:string):Promise<Blob>{return (await request(path)).blob()}
export async function upload<T>(path:string,file:File):Promise<T>{return api<T>(path,{method:'POST',body:file,headers:{'Content-Type':file.type||'application/octet-stream'}})}
export const post=<T,>(path:string,data?:unknown)=>api<T>(path,{method:'POST',body:data===undefined?undefined:JSON.stringify(data)})
export const put=<T,>(path:string,data:unknown)=>api<T>(path,{method:'PUT',body:JSON.stringify(data)})
export const del=<T,>(path:string)=>api<T>(path,{method:'DELETE'})

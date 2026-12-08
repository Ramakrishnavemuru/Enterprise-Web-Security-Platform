import {useCallback,useEffect,useRef,useState} from 'react'
export function useLoad<T>(load:()=>Promise<T>,deps:unknown[]=[]){
 const latest=useRef(load);latest.current=load
 const request=useRef(0)
 const [data,setData]=useState<T|null>(null),[loading,setLoading]=useState(true),[error,setError]=useState('')
 const reload=useCallback(async()=>{const id=++request.current;setLoading(true);setError('');try{const result=await latest.current();if(id===request.current)setData(result)}catch(e){if(id===request.current)setError((e as Error).message)}finally{if(id===request.current)setLoading(false)}},[])
 const dependencyKey=JSON.stringify(deps)
 useEffect(()=>{void reload();const counter=request;return()=>{counter.current++}},[dependencyKey,reload])
 return {data,loading,error,reload}
}

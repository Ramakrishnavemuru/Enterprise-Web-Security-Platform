import {expect,it,vi} from 'vitest'
import {post} from '../services/api'
import {render,screen,fireEvent} from '@testing-library/react'
import {MemoryRouter} from 'react-router-dom'
import Auth from './Auth'
vi.mock('../services/api',()=>({post:vi.fn(),token:{set:vi.fn()}}))
it('requires a twelve-character registration password',()=>{render(<MemoryRouter><Auth register/></MemoryRouter>);const email=screen.getByRole('textbox',{name:/email address/i});const password=screen.getByLabelText(/password/i) as HTMLInputElement;fireEvent.change(email,{target:{value:'a@example.com'}});fireEvent.change(password,{target:{value:'short'}});expect(password.minLength).toBe(12);fireEvent.submit(password.closest('form')!);expect(post).not.toHaveBeenCalled();expect(screen.getByRole('alert').textContent).toContain('at least 12 characters')})

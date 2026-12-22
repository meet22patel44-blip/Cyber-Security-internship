import React, { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { apiClient, getStoredToken, setStoredToken } from '../services/api'
import type { User } from '../types'

interface AuthContextValue {
  user: User | null
  loading: boolean
  isAdmin: boolean
  login: (identifier: string, password: string) => Promise<void>
  register: (payload: {
    email: string
    username: string
    full_name: string
    password: string
  }) => Promise<void>
  logout: () => Promise<void>
  refreshUser: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined)

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState<boolean>(true)

  const refreshUser = useCallback(async () => {
    const token = getStoredToken()
    if (!token) {
      setUser(null)
      setLoading(false)
      return
    }
    try {
      const res = await apiClient.get<User>('/auth/me')
      setUser(res.data)
    } catch {
      setStoredToken(null)
      setUser(null)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refreshUser()
    const handleUnauthorized = () => {
      setUser(null)
    }
    window.addEventListener('apisentinel:unauthorized', handleUnauthorized)
    return () => window.removeEventListener('apisentinel:unauthorized', handleUnauthorized)
  }, [refreshUser])

  const login = async (identifier: string, password: string) => {
    const res = await apiClient.post<{ access_token: string; user: User }>('/auth/login', {
      identifier,
      password,
    })
    setStoredToken(res.data.access_token)
    setUser(res.data.user)
  }

  const register = async (payload: {
    email: string
    username: string
    full_name: string
    password: string
  }) => {
    const res = await apiClient.post<{ access_token: string; user: User }>('/auth/register', payload)
    setStoredToken(res.data.access_token)
    setUser(res.data.user)
  }

  const logout = async () => {
    try {
      if (getStoredToken()) {
        await apiClient.post('/auth/logout')
      }
    } finally {
      setStoredToken(null)
      setUser(null)
    }
  }

  const isAdmin = user?.role?.name?.toLowerCase() === 'admin'

  return (
    <AuthContext.Provider value={{ user, loading, isAdmin, login, register, logout, refreshUser }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider')
  }
  return ctx
}

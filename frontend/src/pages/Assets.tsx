import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '../hooks/api'
import { Plus, Search, Eye, Trash2 } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader } from '../components/ui/Card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/Table'
import { formatRelativeTime, getSeverityColor, getStatusColor, truncate } from '../utils/cn'
import toast from 'react-hot-toast'
import { Asset, AssetCreate, AssetListResponse, AssetType, AssetStatus, AssetCriticality } from '../types'
import { useNavigate } from 'react-router-dom'

export function Assets() {
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [showCreateModal, setShowCreateModal] = useState(false)
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  const { data, isLoading } = useQuery({
    queryKey: ['assets', page, search, typeFilter, statusFilter],
    queryFn: async () => {
      const params = new URLSearchParams({
        page: page.toString(),
        page_size: '20',
      })
      if (search) params.append('search', search)
      if (typeFilter) params.append('type', typeFilter)
      if (statusFilter) params.append('status', statusFilter)
      const res = await api.get<AssetListResponse>(`/assets?${params}`)
      return res.data
    },
  })

  const createMutation = useMutation({
    mutationFn: (newAsset: AssetCreate) => api.post<Asset>('/assets', newAsset),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['assets'] })
      toast.success('Asset created successfully')
      setShowCreateModal(false)
    },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to create asset'),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/assets/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['assets'] })
      toast.success('Asset deleted')
    },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to delete asset'),
  })

  const handleCreate = (asset: AssetCreate) => createMutation.mutate(asset)
  const handleDelete = (id: string) => {
    if (confirm('Are you sure you want to delete this asset?')) {
      deleteMutation.mutate(id)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">Assets</h1>
          <p className="text-muted-foreground mt-1">Manage and monitor your digital assets</p>
        </div>
        <Button onClick={() => setShowCreateModal(true)}><Plus className="h-4 w-4 mr-2" /> Add Asset</Button>
      </div>

      <Card>
        <CardHeader>
          <div className="flex flex-col sm:flex-row gap-4">
            <div className="relative flex-1 max-w-md">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search assets..."
                value={search}
                onChange={(e) => { setSearch(e.target.value); setPage(1); }}
                className="pl-10"
              />
            </div>
            <select
              value={typeFilter}
              onChange={(e) => { setTypeFilter(e.target.value); setPage(1); }}
              className="input w-auto"
            >
              <option value="">All Types</option>
              {['domain', 'subdomain', 'ip_address', 'cidr', 'url', 'service', 'certificate', 'email', 'social_media', 'mobile_app', 'cloud_resource', 'iot_device'].map((t) => (
                <option key={t} value={t}>{t.replace('_', ' ')}</option>
              ))}
            </select>
            <select
              value={statusFilter}
              onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }}
              className="input w-auto"
            >
              <option value="">All Statuses</option>
              {['active', 'inactive', 'unknown', 'decommissioned'].map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>
        </CardHeader>
        <CardContent>
          {isLoading ? (
            <div className="flex justify-center py-12">
              <div className="animate-spin rounded-full h-8 w-8 border-4 border-primary border-t-transparent" />
            </div>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Type</TableHead>
                    <TableHead>Value</TableHead>
                    <TableHead>Criticality</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Risk Score</TableHead>
                    <TableHead>Vulns</TableHead>
                    <TableHead>Last Seen</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data?.assets.map((asset) => (
                    <TableRow key={asset.id}>
                      <TableCell>
                        <div>
                          <p className="font-medium truncate max-w-xs">{asset.name}</p>
                          {asset.tags.length > 0 && (
                            <div className="flex flex-wrap gap-1 mt-1">
                              {asset.tags.slice(0, 3).map((tag) => (
                                <Badge key={tag} variant="outline" className="text-xs">{tag}</Badge>
                              ))}
                              {asset.tags.length > 3 && (
                                <Badge variant="outline" className="text-xs">+{asset.tags.length - 3}</Badge>
                              )}
                            </div>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline">{asset.type.replace('_', ' ')}</Badge>
                      </TableCell>
                      <TableCell>
                        <code className="text-sm">{truncate(asset.value, 50)}</code>
                      </TableCell>
                      <TableCell>
                        <Badge className={getSeverityColor(asset.criticality)}>{asset.criticality}</Badge>
                      </TableCell>
                      <TableCell>
                        <Badge className={getStatusColor(asset.status)}>{asset.status}</Badge>
                      </TableCell>
                      <TableCell>
                        <span className={asset.risk_score >= 7 ? 'text-red-600' : asset.risk_score >= 4 ? 'text-yellow-600' : 'text-green-600'}>
                          {asset.risk_score.toFixed(1)}
                        </span>
                      </TableCell>
                      <TableCell>
                        {asset.vulnerabilities_count > 0 ? (
                          <span className="text-red-600 font-medium">{asset.vulnerabilities_count}</span>
                        ) : (
                          <span className="text-green-600">0</span>
                        )}
                      </TableCell>
                      <TableCell>{formatRelativeTime(asset.last_seen)}</TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-2">
                          <Button variant="ghost" size="icon" onClick={() => navigate(`/assets/${asset.id}`)}>
                            <Eye className="h-4 w-4" />
                          </Button>
                          <Button variant="ghost" size="icon" onClick={() => handleDelete(asset.id)} disabled={deleteMutation.isPending}>
                            <Trash2 className="h-4 w-4 text-destructive" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>

              {data && data.total_pages > 1 && (
                <div className="flex items-center justify-center gap-2 mt-4">
                  <Button variant="outline" size="sm" onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1}>
                    Previous
                  </Button>
                  <span className="text-sm text-muted-foreground">Page {page} of {data.total_pages}</span>
                  <Button variant="outline" size="sm" onClick={() => setPage(p => Math.min(data.total_pages, p + 1))} disabled={page === data.total_pages}>
                    Next
                  </Button>
                </div>
              )}
            </>
          )}
        </CardContent>
      </Card>

      {showCreateModal && (
        <CreateAssetModal
          onClose={() => setShowCreateModal(false)}
          onSuccess={() => queryClient.invalidateQueries({ queryKey: ['assets'] })}
        />
      )}
    </div>
  )
}

function CreateAssetModal({ onClose, onSuccess }: { onClose: () => void; onSuccess: () => void }) {
  const [formData, setFormData] = useState<AssetCreate>({
    name: '',
    type: 'domain',
    value: '',
    description: '',
    tags: [],
    criticality: 'medium',
    status: 'unknown',
  })
  const [isSubmitting, setIsSubmitting] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setIsSubmitting(true)
    try {
      await api.post<Asset>('/assets', formData)
      toast.success('Asset created')
      setFormData({ name: '', type: 'domain', value: '', description: '', tags: [], criticality: 'medium', status: 'unknown' })
      onSuccess()
      onClose()
    } catch (error: any) {
      toast.error(error.response?.data?.error || 'Failed to create asset')
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50" onClick={onClose}>
      <div className="bg-card rounded-lg shadow-xl w-full max-w-md mx-4 max-h-[90vh] overflow-y-auto" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between p-4 border-b">
          <h2 className="text-lg font-semibold">Create Asset</h2>
          <button onClick={onClose} className="text-muted-foreground hover:text-foreground">✕</button>
        </div>
        <form onSubmit={handleSubmit} className="p-4 space-y-4">
          <div>
            <label className="label">Name</label>
            <Input value={formData.name} onChange={(e) => setFormData({...formData, name: e.target.value})} required />
          </div>
          <div>
            <label className="label">Type</label>
            <select value={formData.type} onChange={(e) => setFormData({...formData, type: e.target.value as AssetType})} className="input">
              {['domain', 'subdomain', 'ip_address', 'cidr', 'url', 'service', 'certificate', 'email', 'social_media', 'mobile_app', 'cloud_resource', 'iot_device'].map((t) => (
                <option key={t} value={t}>{t.replace('_', ' ')}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="label">Value</label>
            <Input value={formData.value} onChange={(e) => setFormData({...formData, value: e.target.value})} required />
          </div>
          <div>
            <label className="label">Criticality</label>
            <select value={formData.criticality} onChange={(e) => setFormData({...formData, criticality: e.target.value as AssetCriticality})} className="input">
              {['critical', 'high', 'medium', 'low', 'info'].map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Status</label>
            <select value={formData.status} onChange={(e) => setFormData({...formData, status: e.target.value as AssetStatus})} className="input">
              {['active', 'inactive', 'unknown', 'decommissioned'].map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Tags (comma separated)</label>
            <Input value={(formData.tags || []).join(', ')} onChange={(e) => setFormData({...formData, tags: e.target.value.split(',').map(t => t.trim()).filter(Boolean)})} />
          </div>
          <div className="flex justify-end gap-2 pt-4">
            <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
            <Button type="submit" loading={isSubmitting}>Create</Button>
          </div>
        </form>
      </div>
    </div>
  )
}
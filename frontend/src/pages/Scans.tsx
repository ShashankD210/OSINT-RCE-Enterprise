import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '../hooks/api'
import { Plus, Search, Play, Square, RefreshCw, Eye, Trash2, Clock, CheckCircle, XCircle, Loader2, X } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader } from '../components/ui/Card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/Table'
import { formatRelativeTime, getStatusColor, cn } from '../utils/cn'
import toast from 'react-hot-toast'
import { Scan, ScanCreate, ScanListResponse, ScanStatus, ScanType } from '../types'
import { useNavigate } from 'react-router-dom'

export function Scans() {
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [showCreateModal, setShowCreateModal] = useState(false)
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  const { data, isLoading } = useQuery({
    queryKey: ['scans', page, search, statusFilter],
    queryFn: async () => {
      const params = new URLSearchParams({
        page: page.toString(),
        page_size: '20',
      })
      if (search) params.append('search', search)
      if (statusFilter) params.append('status', statusFilter)
      const res = await api.get<ScanListResponse>(`/osint/scans?${params}`)
      return res.data
    },
  })

  const createMutation = useMutation({
    mutationFn: (newScan: ScanCreate) => api.post<Scan>('/osint/scans', newScan),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] })
      toast.success('Scan created')
      setShowCreateModal(false)
    },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to create scan'),
  })

  const startMutation = useMutation({
    mutationFn: (id: string) => api.post(`/osint/scans/${id}/start`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['scans'] }),
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to start scan'),
  })

  const cancelMutation = useMutation({
    mutationFn: (id: string) => api.post(`/osint/scans/${id}/cancel`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['scans'] }),
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to cancel scan'),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/osint/scans/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] })
      toast.success('Scan deleted')
    },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to delete scan'),
  })

  const getStatusIcon = (status: ScanStatus) => {
    switch (status) {
      case 'running': return <Loader2 className="h-4 w-4 animate-spin" />
      case 'completed': return <CheckCircle className="h-4 w-4" />
      case 'failed': return <XCircle className="h-4 w-4" />
      case 'cancelled': return <Clock className="h-4 w-4" />
      default: return <Clock className="h-4 w-4" />
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">Scans</h1>
          <p className="text-muted-foreground mt-1">Manage and monitor security scans</p>
        </div>
        <Button onClick={() => setShowCreateModal(true)}><Plus className="h-4 w-4 mr-2" /> New Scan</Button>
      </div>

      <Card>
        <CardHeader>
          <div className="flex flex-col sm:flex-row gap-4">
            <div className="relative flex-1 max-w-md">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search scans..."
                value={search}
                onChange={(e) => { setSearch(e.target.value); setPage(1); }}
                className="pl-10"
              />
            </div>
            <select
              value={statusFilter}
              onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }}
              className="input w-auto"
            >
              <option value="">All Statuses</option>
              {['pending', 'running', 'completed', 'failed', 'cancelled'].map((s) => (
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
                    <TableHead>Types</TableHead>
                    <TableHead>Targets</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Progress</TableHead>
                    <TableHead>Started</TableHead>
                    <TableHead>Completed</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data?.scans.map((scan) => (
                    <TableRow key={scan.id}>
                      <TableCell className="font-medium">{scan.name}</TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {scan.scan_types.map((type) => (
                            <Badge key={type} variant="outline" className="text-xs">{type.replace('_', ' ')}</Badge>
                          ))}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {scan.targets.slice(0, 2).map((target) => (
                            <Badge key={target} variant="outline" className="text-xs">{target}</Badge>
                          ))}
                          {scan.targets.length > 2 && <Badge variant="outline" className="text-xs">+{scan.targets.length - 2}</Badge>}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge className={cn(getStatusColor(scan.status), 'gap-1')}>
                          {getStatusIcon(scan.status)}
                          {scan.status}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <div className="w-32">
                          <div className="h-2 bg-muted rounded-full overflow-hidden">
                            <div
                              className="h-full bg-primary transition-all"
                              style={{ width: `${scan.progress}%` }}
                            />
                          </div>
                          <span className="text-xs text-muted-foreground">{scan.progress}%</span>
                        </div>
                      </TableCell>
                      <TableCell>{scan.started_at ? formatRelativeTime(scan.started_at) : '-'}</TableCell>
                      <TableCell>{scan.completed_at ? formatRelativeTime(scan.completed_at) : '-'}</TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-2">
                          <Button variant="ghost" size="icon" onClick={() => navigate(`/scans/${scan.id}`)}>
                            <Eye className="h-4 w-4" />
                          </Button>
                          {scan.status === 'pending' && (
                            <Button variant="ghost" size="icon" onClick={() => startMutation.mutate(scan.id)} loading={startMutation.isPending}>
                              <Play className="h-4 w-4" />
                            </Button>
                          )}
                          {scan.status === 'running' && (
                            <Button variant="ghost" size="icon" onClick={() => cancelMutation.mutate(scan.id)} loading={cancelMutation.isPending}>
                              <Square className="h-4 w-4" />
                            </Button>
                          )}
                          {(scan.status === 'completed' || scan.status === 'failed' || scan.status === 'cancelled') && (
                            <Button variant="ghost" size="icon" onClick={() => { if (confirm('Delete this scan?')) deleteMutation.mutate(scan.id) }} disabled={deleteMutation.isPending}>
                              <Trash2 className="h-4 w-4 text-destructive" />
                            </Button>
                          )}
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
        <CreateScanModal
          onClose={() => setShowCreateModal(false)}
          onSuccess={() => queryClient.invalidateQueries({ queryKey: ['scans'] })}
        />
      )}
    </div>
  )
}

function CreateScanModal({ onClose, onSuccess }: { onClose: () => void; onSuccess: () => void }) {
  const [formData, setFormData] = useState<ScanCreate>({
    name: '',
    scan_types: ['subdomain_enumeration'],
    targets: [''],
    options: {},
    asset_ids: [],
  })
  const [isSubmitting, setIsSubmitting] = useState(false)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setIsSubmitting(true)
    try {
      await api.post<Scan>('/osint/scans', formData)
      toast.success('Scan created')
      setFormData({ name: '', scan_types: ['subdomain_enumeration'], targets: [''], options: {}, asset_ids: [] })
      onSuccess()
      onClose()
    } catch (error: any) {
      toast.error(error.response?.data?.error || 'Failed to create scan')
    } finally {
      setIsSubmitting(false)
    }
  }

  const addTarget = () => setFormData({...formData, targets: [...formData.targets, '']})
  const removeTarget = (index: number) => setFormData({...formData, targets: formData.targets.filter((_, i) => i !== index)})
  const toggleScanType = (type: ScanType) => setFormData({
    ...formData,
    scan_types: formData.scan_types.includes(type)
      ? formData.scan_types.filter(t => t !== type)
      : [...formData.scan_types, type]
  })

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50" onClick={onClose}>
      <div className="bg-card rounded-lg shadow-xl w-full max-w-2xl mx-4 max-h-[90vh] overflow-y-auto" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between p-4 border-b">
          <h2 className="text-lg font-semibold">Create Scan</h2>
          <button onClick={onClose} className="text-muted-foreground hover:text-foreground">✕</button>
        </div>
        <form onSubmit={handleSubmit} className="p-4 space-y-4">
          <div>
            <label className="label">Scan Name</label>
            <Input value={formData.name} onChange={(e) => setFormData({...formData, name: e.target.value})} required />
          </div>
          <div>
            <label className="label">Scan Types</label>
            <div className="flex flex-wrap gap-2">
              {(['subdomain_enumeration', 'port_scan', 'service_detection', 'ssl_certificate', 'dns_records', 'whois', 'technology_detection', 'content_discovery', 'vulnerability_scan', 'threat_intelligence'] as ScanType[]).map((type) => (
                <label key={type} className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={formData.scan_types.includes(type)}
                    onChange={() => toggleScanType(type)}
                    className="h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
                  />
                  <span className="text-sm capitalize">{type.replace('_', ' ')}</span>
                </label>
              ))}
            </div>
          </div>
          <div>
            <label className="label">Targets</label>
            {formData.targets.map((target, index) => (
              <div key={index} className="flex gap-2">
                <Input
                  value={target}
                  onChange={(e) => setFormData({...formData, targets: formData.targets.map((t, i) => i === index ? e.target.value : t)})}
                  placeholder="example.com or 192.168.1.1"
                  className="flex-1"
                />
                {formData.targets.length > 1 && (
                  <Button type="button" variant="ghost" size="icon" onClick={() => removeTarget(index)}>
                    <X className="h-4 w-4" />
                  </Button>
                )}
              </div>
            ))}
            {formData.targets.length < 10 && (
              <Button type="button" variant="outline" size="sm" className="mt-2" onClick={addTarget}>
                <Plus className="h-4 w-4 mr-1" /> Add Target
              </Button>
            )}
          </div>
          <div className="flex justify-end gap-2 pt-4">
            <Button type="button" variant="secondary" onClick={onClose}>Cancel</Button>
            <Button type="submit" loading={isSubmitting}>Create Scan</Button>
          </div>
        </form>
      </div>
    </div>
  )
}
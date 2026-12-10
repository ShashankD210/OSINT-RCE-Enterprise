import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '../hooks/api'
import { Search, Filter, AlertTriangle, Eye, Trash2, RefreshCw } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader } from '../components/ui/Card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/Table'
import { formatRelativeTime, getSeverityColor, getStatusColor, cn, truncate } from '../utils/cn'
import toast from 'react-hot-toast'
import { Vulnerability, VulnerabilityCreate, VulnerabilityListResponse, VulnerabilitySeverity, VulnerabilityStatus, ExploitStatus } from '../types'
import { useNavigate } from 'react-router-dom'

export function Vulnerabilities() {
  const [page, setPage] = useState(1)
  const [search, setSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  const { data, isLoading } = useQuery({
    queryKey: ['vulnerabilities', page, search, severityFilter, statusFilter],
    queryFn: async () => {
      const params = new URLSearchParams({
        page: page.toString(),
        page_size: '20',
      })
      if (search) params.append('search', search)
      if (severityFilter) params.append('severity', severityFilter)
      if (statusFilter) params.append('status', statusFilter)
      const res = await api.get<VulnerabilityListResponse>(`/vulnerabilities?${params}`)
      return res.data
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/vulnerabilities/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['vulnerabilities'] })
      toast.success('Vulnerability deleted')
    },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to delete vulnerability'),
  })

  const handleDelete = (id: string) => {
    if (confirm('Are you sure you want to delete this vulnerability?')) {
      deleteMutation.mutate(id)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">Vulnerabilities</h1>
          <p className="text-muted-foreground mt-1">Track and manage security vulnerabilities</p>
        </div>
        <Button variant="outline" onClick={() => {}}><RefreshCw className="h-4 w-4 mr-2" /> Sync CVEs</Button>
      </div>

      <Card>
        <CardHeader>
          <div className="flex flex-col sm:flex-row gap-4">
            <div className="relative flex-1 max-w-md">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search vulnerabilities..."
                value={search}
                onChange={(e) => { setSearch(e.target.value); setPage(1); }}
                className="pl-10"
              />
            </div>
            <select
              value={severityFilter}
              onChange={(e) => { setSeverityFilter(e.target.value); setPage(1); }}
              className="input w-auto"
            >
              <option value="">All Severities</option>
              {['critical', 'high', 'medium', 'low', 'none', 'unknown'].map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
            <select
              value={statusFilter}
              onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }}
              className="input w-auto"
            >
              <option value="">All Statuses</option>
              {['open', 'in_progress', 'remediated', 'false_positive', 'accepted_risk', 'ignored'].map((s) => (
                <option key={s} value={s}>{s.replace('_', ' ')}</option>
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
                    <TableHead>CVE ID</TableHead>
                    <TableHead>Title</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>CVSS</TableHead>
                    <TableHead>Exploit</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Assets</TableHead>
                    <TableHead>Discovered</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data?.vulnerabilities.map((vuln) => (
                    <TableRow key={vuln.id}>
                      <TableCell>
                        {vuln.cve_id ? (
                          <code className="font-mono text-sm">{vuln.cve_id}</code>
                        ) : (
                          <span className="text-muted-text">N/A</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <p className="font-medium truncate max-w-xs">{truncate(vuln.title, 60)}</p>
                      </TableCell>
                      <TableCell>
                        <Badge className={getSeverityColor(vuln.severity)}>{vuln.severity}</Badge>
                      </TableCell>
                      <TableCell>
                        {vuln.cvss_score !== null ? (
                          <span className={vuln.cvss_score >= 7 ? 'text-red-600' : vuln.cvss_score >= 4 ? 'text-yellow-600' : 'text-green-600'} font-medium>
                            {vuln.cvss_score.toFixed(1)}
                          </span>
                        ) : (
                          <span className="text-muted-foreground">N/A</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline" className={getExploitColor(vuln.exploit_status)}>
                          {vuln.exploit_status.replace('_', ' ')}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge className={getStatusColor(vuln.status)}>{vuln.status.replace('_', ' ')}</Badge>
                      </TableCell>
                      <TableCell>{vuln.affected_assets_count}</TableCell>
                      <TableCell>{formatRelativeTime(vuln.discovered_at)}</TableCell>
                      <TableCell className="text-right">
                        <div className="flex items-center justify-end gap-2">
                          <Button variant="ghost" size="icon" onClick={() => navigate(`/vulnerabilities/${vuln.id}`)}>
                            <Eye className="h-4 w-4" />
                          </Button>
                          <Button variant="ghost" size="icon" onClick={() => handleDelete(vuln.id)} disabled={deleteMutation.isPending}>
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
    </div>
  )
}

function getExploitColor(status: string): string {
  switch (status) {
    case 'active_exploitation': return 'bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400'
    case 'exploit_available': return 'bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-400'
    case 'poc_available': return 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400'
    default: return 'bg-gray-100 text-gray-800 dark:bg-gray-900/30 dark:text-gray-400'
  }
}
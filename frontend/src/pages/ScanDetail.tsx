import { useParams } from 'react-router-dom'
import { useQuery, useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../hooks/api'
import { ArrowLeft, Play, Square, RefreshCw, Download, Clock, CheckCircle, XCircle, Loader2, AlertCircle, Server, Shield, Bug, Terminal, FileText, Wifi, Lock, Globe } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Badge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/Table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/ui/Tabs'
import { formatDateTime, formatRelativeTime, getStatusColor, cn, truncate, getSeverityColor } from '../utils/cn'
import { Scan, ScanStatus, ScanType } from '../types'
import { useNavigate } from 'react-router-dom'
import toast from 'react-hot-toast'

export function ScanDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()

  const { data: scan, isLoading, refetch } = useQuery({
    queryKey: ['scan', id],
    queryFn: async () => {
      const res = await api.get<Scan>(`/osint/scans/${id}`)
      return res.data
    },
    enabled: !!id,
    refetchInterval: (query) => query.state.data?.status === 'running' ? 3000 : false,
  })

  const startMutation = useMutation({
    mutationFn: (scanId: string) => api.post(`/osint/scans/${scanId}/start`),
    onSuccess: () => { refetch(); toast.success('Scan started') },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to start scan'),
  })

  const cancelMutation = useMutation({
    mutationFn: (scanId: string) => api.post(`/osint/scans/${scanId}/cancel`),
    onSuccess: () => { refetch(); toast.success('Scan cancelled') },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to cancel scan'),
  })

  const deleteMutation = useMutation({
    mutationFn: (scanId: string) => api.delete(`/osint/scans/${scanId}`),
    onSuccess: () => { toast.success('Scan deleted'); navigate('/scans') },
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

  const getTypeIcon = (type: ScanType) => {
    switch (type) {
      case 'subdomain_enumeration': return <Globe className="h-4 w-4" />
      case 'port_scan': return <Wifi className="h-4 w-4" />
      case 'service_detection': return <Server className="h-4 w-4" />
      case 'ssl_certificate': return <Lock className="h-4 w-4" />
      case 'technology_detection': return <Bug className="h-4 w-4" />
      case 'vulnerability_scan': return <Shield className="h-4 w-4" />
      case 'threat_intelligence': return <FileText className="h-4 w-4" />
      default: return <Terminal className="h-4 w-4" />
    }
  }

  if (isLoading) {
    return (
      <div className="flex justify-center py-12">
        <div className="animate-spin rounded-full h-8 w-8 border-4 border-primary border-t-transparent" />
      </div>
    )
  }

  if (!scan) {
    return (
      <div className="flex justify-center py-12">
        <p className="text-muted-foreground">Scan not found</p>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-4">
        <Button variant="ghost" size="icon" onClick={() => navigate(-1)}>
          <ArrowLeft className="h-4 w-4" />
        </Button>
        <div>
          <h1 className="text-3xl font-bold tracking-tight">{scan.name}</h1>
          <p className="text-muted-foreground">Scan ID: {scan.id}</p>
        </div>
        <div className="flex-1" />
        <div className="flex items-center gap-2">
          <Badge className={cn(getStatusColor(scan.status), 'gap-1')}>
            {getStatusIcon(scan.status)}
            {scan.status}
          </Badge>
          {scan.progress > 0 && scan.progress < 100 && (
            <div className="w-32 h-2 bg-muted rounded-full overflow-hidden">
              <div
                className="h-full bg-primary transition-all"
                style={{ width: `${scan.progress}%` }}
              />
            </div>
          )}
        </div>
        <div className="flex items-center gap-2">
          {scan.status === 'pending' && (
            <Button onClick={() => startMutation.mutate(scan.id)} loading={startMutation.isPending}>
              <Play className="h-4 w-4 mr-2" /> Start
            </Button>
          )}
          {scan.status === 'running' && (
            <Button variant="destructive" onClick={() => cancelMutation.mutate(scan.id)} loading={cancelMutation.isPending}>
              <Square className="h-4 w-4 mr-2" /> Cancel
            </Button>
          )}
          {(scan.status === 'completed' || scan.status === 'failed') && (
            <Button variant="outline" onClick={() => refetch()}>
              <RefreshCw className="h-4 w-4 mr-2" /> Refresh
            </Button>
          )}
          <Button variant="ghost" onClick={() => { if (confirm('Delete this scan?')) deleteMutation.mutate(scan.id) }} disabled={deleteMutation.isPending}>
            <Download className="h-4 w-4" />
          </Button>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Progress</CardTitle>
            <Loader2 className="h-4 w-4 text-blue-500" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold">{scan.progress}%</div>
            <div className="h-2 bg-muted rounded-full overflow-hidden mt-2">
              <div
                className="h-full bg-primary transition-all"
                style={{ width: `${scan.progress}%` }}
              />
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Targets</CardTitle>
            <Wifi className="h-4 w-4 text-green-500" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold">{scan.targets.length}</div>
            <p className="text-sm text-muted-foreground">{scan.targets.slice(0, 2).join(', ')}{scan.targets.length > 2 && ` +${scan.targets.length - 2} more`}</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Scan Types</CardTitle>
            <Shield className="h-4 w-4 text-purple-500" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold">{scan.scan_types.length}</div>
            <div className="flex flex-wrap gap-1 mt-1">
              {scan.scan_types.map((type) => (
                <Badge key={type} variant="outline" className="text-xs gap-1">
                  {getTypeIcon(type)}
                  {type.replace('_', ' ')}
                </Badge>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Duration</CardTitle>
            <Clock className="h-4 w-4 text-orange-500" />
          </CardHeader>
          <CardContent>
            {scan.started_at && scan.completed_at ? (
              <>
                <div className="text-3xl font-bold">
                  {Math.round((new Date(scan.completed_at).getTime() - new Date(scan.started_at).getTime()) / 1000)}s
                </div>
              </>
            ) : scan.started_at ? (
              <>
                <div className="text-3xl font-bold">Running...</div>
                <p className="text-sm text-muted-foreground">Started {formatRelativeTime(scan.started_at)}</p>
              </>
            ) : (
              <div className="text-3xl font-bold text-muted-foreground">—</div>
            )}
          </CardContent>
        </Card>
      </div>

      <Tabs defaultValue="results" className="space-y-4">
        <TabsList>
          <TabsTrigger value="results">Results</TabsTrigger>
          <TabsTrigger value="subdomains">Subdomains</TabsTrigger>
          <TabsTrigger value="ports">Ports</TabsTrigger>
          <TabsTrigger value="services">Services</TabsTrigger>
          <TabsTrigger value="ssl">SSL Certificates</TabsTrigger>
          <TabsTrigger value="technologies">Technologies</TabsTrigger>
          <TabsTrigger value="vulnerabilities">Vulnerabilities</TabsTrigger>
          <TabsTrigger value="raw">Raw Data</TabsTrigger>
        </TabsList>

        <TabsContent value="results">
          <Card>
            <CardHeader>
              <CardTitle>Scan Summary</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {scan.error && (
                <div className="p-4 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg">
                  <div className="flex items-center gap-2">
                    <AlertCircle className="h-5 w-5 text-red-500" />
                    <span className="font-medium text-red-800 dark:text-red-400">Scan Error</span>
                  </div>
                  <p className="mt-2 text-red-700 dark:text-red-300">{scan.error}</p>
                </div>
              )}

              <div className="grid gap-4 md:grid-cols-2">
                <div className="space-y-2">
                  <h4 className="font-medium">Scan Configuration</h4>
                  <dl className="space-y-1 text-sm">
                    <div className="flex justify-between"><dt className="text-muted-foreground">Name</dt><dd>{scan.name}</dd></div>
                    <div className="flex justify-between"><dt className="text-muted-foreground">Types</dt><dd>{scan.scan_types.join(', ')}</dd></div>
                    <div className="flex justify-between"><dt className="text-muted-foreground">Targets</dt><dd>{scan.targets.length}</dd></div>
                    <div className="flex justify-between"><dt className="text-muted-foreground">Options</dt><dd>{Object.keys(scan.options).length} configured</dd></div>
                  </dl>
                </div>
                <div className="space-y-2">
                  <h4 className="font-medium">Timing</h4>
                  <dl className="space-y-1 text-sm">
                    <div className="flex justify-between"><dt className="text-muted-foreground">Created</dt><dd>{formatDateTime(scan.created_at)}</dd></div>
                    <div className="flex justify-between"><dt className="text-muted-foreground">Started</dt><dd>{scan.started_at ? formatDateTime(scan.started_at) : 'Not started'}</dd></div>
                    <div className="flex justify-between"><dt className="text-muted-foreground">Completed</dt><dd>{scan.completed_at ? formatDateTime(scan.completed_at) : 'Not completed'}</dd></div>
                    <div className="flex justify-between"><dt className="text-muted-foreground">Status</dt><dd><Badge className={getStatusColor(scan.status)}>{scan.status}</Badge></dd></div>
                  </dl>
                </div>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="subdomains">
          <ScanResultsTable
            data={scan.results?.subdomains || []}
            columns={[
              { key: 'subdomain', header: 'Subdomain', render: (v: any) => <code>{v.subdomain}</code> },
              { key: 'source', header: 'Source' },
              { key: 'ip_addresses', header: 'IP Addresses', render: (v: any) => v.ip_addresses?.join(', ') || '—' },
              { key: 'status_code', header: 'Status' },
              { key: 'title', header: 'Title', render: (v: any) => truncate(v.title || '', 50) },
              { key: 'technologies', header: 'Technologies', render: (v: any) => v.technologies?.join(', ') || '—' },
              { key: 'discovered_at', header: 'Discovered', render: (v: any) => formatRelativeTime(v.discovered_at) },
            ]}
          />
        </TabsContent>

        <TabsContent value="ports">
          <ScanResultsTable
            data={scan.results?.ports || []}
            columns={[
              { key: 'ip', header: 'IP', render: (v: any) => <code>{v.ip}</code> },
              { key: 'port', header: 'Port' },
              { key: 'protocol', header: 'Protocol' },
              { key: 'state', header: 'State', render: (v: any) => <Badge variant="outline">{v.state}</Badge> },
              { key: 'service', header: 'Service' },
              { key: 'version', header: 'Version' },
              { key: 'banner', header: 'Banner', render: (v: any) => truncate(v.banner || '', 60) },
            ]}
          />
        </TabsContent>

        <TabsContent value="services">
          <ScanResultsTable
            data={scan.results?.services || []}
            columns={[
              { key: 'ip', header: 'IP' },
              { key: 'port', header: 'Port' },
              { key: 'service', header: 'Service' },
              { key: 'version', header: 'Version' },
              { key: 'banner', header: 'Banner', render: (v: any) => truncate(v.banner || '', 80) },
            ]}
          />
        </TabsContent>

        <TabsContent value="ssl">
          <ScanResultsTable
            data={scan.results?.ssl || []}
            columns={[
              { key: 'domain', header: 'Domain', render: (v: any) => <code>{v.domain}</code> },
              { key: 'issuer', header: 'Issuer' },
              { key: 'subject', header: 'Subject' },
              { key: 'valid_from', header: 'Valid From', render: (v: any) => formatDateTime(v.valid_from) },
              { key: 'valid_to', header: 'Valid To', render: (v: any) => formatDateTime(v.valid_to) },
              { key: 'grade', header: 'Grade' },
              { key: 'issues', header: 'Issues', render: (v: any) => v.issues?.join(', ') || 'None' },
            ]}
          />
        </TabsContent>

        <TabsContent value="technologies">
          <ScanResultsTable
            data={scan.results?.technologies || []}
            columns={[
              { key: 'name', header: 'Technology', render: (v: any) => <span className="font-medium">{v.name}</span> },
              { key: 'version', header: 'Version' },
              { key: 'categories', header: 'Categories', render: (v: any) => v.categories?.join(', ') || '—' },
              { key: 'confidence', header: 'Confidence', render: (v: any) => `${v.confidence}%` },
            ]}
          />
        </TabsContent>

        <TabsContent value="vulnerabilities">
          <ScanResultsTable
            data={scan.results?.vulnerabilities || []}
            columns={[
              { key: 'cve_id', header: 'CVE', render: (v: any) => v.cve_id ? <code>{v.cve_id}</code> : 'N/A' },
              { key: 'title', header: 'Title', render: (v: any) => truncate(v.title, 60) },
              { key: 'severity', header: 'Severity', render: (v: any) => <Badge className={getSeverityColor(v.severity)}>{v.severity}</Badge> },
              { key: 'cvss_score', header: 'CVSS' },
              { key: 'exploit_status', header: 'Exploit', render: (v: any) => <Badge variant="outline">{v.exploit_status}</Badge> },
            ]}
          />
        </TabsContent>

        <TabsContent value="raw">
          <Card>
            <CardHeader>
              <CardTitle>Raw Scan Results (JSON)</CardTitle>
            </CardHeader>
            <CardContent>
              <pre className="text-sm bg-muted p-4 rounded overflow-auto max-h-[60vh] font-mono">
                {JSON.stringify(scan.results, null, 2)}
              </pre>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  )
}

function ScanResultsTable({ data, columns }: { data: any[]; columns: { key: string; header: string; render?: (v: any) => React.ReactNode }[] }) {
  if (data.length === 0) {
    return (
      <Card>
        <CardContent className="py-12 text-center text-muted-foreground">
          No results found
        </CardContent>
      </Card>
    )
  }

  return (
    <Card>
      <CardContent>
        <Table>
          <TableHeader>
            <TableRow>
              {columns.map((col) => <TableHead key={col.key}>{col.header}</TableHead>)}
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.map((row, rowIndex) => (
              <TableRow key={rowIndex}>
                {columns.map((col) => (
                  <TableCell key={col.key}>
                    {col.render ? col.render(row) : row[col.key] ?? '—'}
                  </TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  )
}
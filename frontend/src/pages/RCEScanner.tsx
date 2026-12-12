import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api } from '../hooks/api'
import { Play, Target, Bug, Shield, CheckCircle, XCircle, Loader2, Clock, Eye, Zap, Search, Globe, FileText, Server, Lock } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/Table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/ui/Tabs'
import { formatRelativeTime, getSeverityColor, getStatusColor, cn } from '../utils/cn'
import toast from 'react-hot-toast'
import { 
  RCEScanRequest, 
  RCEScanResponse, 
  BBPProgramsResponse,
  EnvironmentScanRequest,
  EnvironmentScanResponse,
  ScanCategory,
  FindingSeverity
} from '../types'

function getCategoryIcon(category: ScanCategory) {
  switch (category) {
    case 'rce': return <Zap className="h-3 w-3" />
    case 'cve': return <Shield className="h-3 w-3" />
    case 'vulnerability': return <Bug className="h-3 w-3" />
    case 'misconfiguration': return <Server className="h-3 w-3" />
    case 'info_disclosure': return <Search className="h-3 w-3" />
    case 'exposed_service': return <Server className="h-3 w-3" />
    case 'ssl_tls': return <Lock className="h-3 w-3" />
    default: return <Zap className="h-3 w-3" />
  }
}

function getStatusIcon(status: string) {
  switch (status) {
    case 'completed':
      return <CheckCircle className="h-3 w-3" />
    case 'failed':
      return <XCircle className="h-3 w-3" />
    case 'running':
    case 'pending':
      return <Loader2 className="h-3 w-3 animate-spin" />
    default:
      return null
  }
}

export function RCEScanner() {
  const [activeTab, setActiveTab] = useState<'scan' | 'environment' | 'bbp' | 'history' | 'cves'>('scan')
  const [scanForm, setScanForm] = useState<RCEScanRequest>({
    target: '',
    target_type: 'auto',
    deep_scan: false,
    check_known_cves: true,
    check_bbp_programs: true,
  })
  const [envScanForm, setEnvScanForm] = useState<EnvironmentScanRequest>({
    targets: [''],
    output_formats: ['json', 'html', 'pdf'],
    include_remediation: true,
  })
  const [scanResults, setScanResults] = useState<RCEScanResponse | null>(null)
  const [envScanResults, setEnvScanResults] = useState<EnvironmentScanResponse | null>(null)
  const queryClient = useQueryClient()

  const scanMutation = useMutation({
    mutationFn: (data: RCEScanRequest) => api.post<RCEScanResponse>('/rce/scan', data),
    onSuccess: (result) => {
      toast.success('RCE scan started')
      pollScanResult(result.data.scan_id)
    },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to start scan'),
  })

  const envScanMutation = useMutation({
    mutationFn: (data: EnvironmentScanRequest) => api.post<EnvironmentScanResponse>('/rce/environment/scan', data),
    onSuccess: (result) => {
      toast.success('Environment scan started')
      pollEnvScanResult(result.data.scan_id)
    },
    onError: (error: any) => toast.error(error.response?.data?.error || 'Failed to start environment scan'),
  })

  const pollScanResult = async (scanId: string) => {
    const checkStatus = async () => {
      try {
        const response = await api.get<RCEScanResponse>(`/rce/scan/${scanId}`)
        setScanResults(response.data)
        if (response.data.status === 'running' || response.data.status === 'pending') {
          setTimeout(checkStatus, 3000)
        } else {
          toast.success(`Scan completed: ${response.data.total_findings} findings`)
          queryClient.invalidateQueries({ queryKey: ['rce-history'] })
        }
      } catch (error) {
        console.error('Poll error:', error)
      }
    }
    checkStatus()
  }

  const pollEnvScanResult = async (scanId: string) => {
    const checkStatus = async () => {
      try {
        const response = await api.get<EnvironmentScanResponse>(`/rce/environment/scan/${scanId}`)
        setEnvScanResults(response.data)
        if (response.data.findings.length > 0 && response.data.duration_seconds === 0) {
          // Still running, poll again
          setTimeout(checkStatus, 3000)
        } else if (response.data.report_paths && Object.keys(response.data.report_paths).length > 0) {
          // Reports generated
          toast.success(`Environment scan completed: ${response.data.stats.total} findings. Reports ready.`)
          queryClient.invalidateQueries({ queryKey: ['env-history'] })
        } else {
          // Check if completed
          setTimeout(checkStatus, 3000)
        }
      } catch (error) {
        console.error('Env poll error:', error)
      }
    }
    checkStatus()
  }

  const handleScanSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!scanForm.target.trim()) {
      toast.error('Please enter a target')
      return
    }
    scanMutation.mutate(scanForm)
  }

  const handleEnvScanSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    const validTargets = envScanForm.targets.filter(t => t.trim())
    if (validTargets.length === 0) {
      toast.error('Please enter at least one target')
      return
    }
    envScanMutation.mutate({ ...envScanForm, targets: validTargets })
  }

  const { data: bbpPrograms } = useQuery({
    queryKey: ['rce-bbp-programs'],
    queryFn: async () => {
      const res = await api.get<BBPProgramsResponse>('/rce/bbp/programs')
      return res.data
    },
  })

  const { data: cveList } = useQuery({
    queryKey: ['rce-known-cves'],
    queryFn: async () => {
      const res = await api.get('/rce/cve/rce-list?min_cvss=7.0&limit=20')
      return res.data.cves
    },
  })

  const { data: history } = useQuery({
    queryKey: ['rce-history'],
    queryFn: async () => {
      const res = await api.get('/rce/history?page=1&page_size=20')
      return res.data
    },
  })

  const { data: envHistory } = useQuery({
    queryKey: ['env-history'],
    queryFn: async () => {
      const res = await api.get('/rce/environment/history?page=1&page_size=20')
      return res.data
    },
  })

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">RCE Scanner</h1>
          <p className="text-muted-foreground mt-1">Find Remote Code Execution vulnerabilities in targets and bug bounty programs</p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="gap-1"><Zap className="h-3 w-3" /> RCE Focused</Badge>
          <Badge variant="outline" className="gap-1"><Bug className="h-3 w-3" /> BBP/VDP Ready</Badge>
        </div>
      </div>

      <Tabs defaultValue="scan" value={activeTab} onValueChange={(value) => setActiveTab(value as 'scan' | 'environment' | 'bbp' | 'history' | 'cves')} className="space-y-4">
        <TabsList>
          <TabsTrigger value="scan"><Target className="h-4 w-4 mr-2" /> Scan Target</TabsTrigger>
          <TabsTrigger value="environment"><Globe className="h-4 w-4 mr-2" /> Environment Scanner</TabsTrigger>
          <TabsTrigger value="bbp"><Bug className="h-4 w-4 mr-2" /> BBP/VDP Programs</TabsTrigger>
          <TabsTrigger value="history"><Clock className="h-4 w-4 mr-2" /> Scan History</TabsTrigger>
          <TabsTrigger value="cves"><Shield className="h-4 w-4 mr-2" /> Known RCE CVEs</TabsTrigger>
        </TabsList>

        <TabsContent value="scan">
          <Card>
            <CardHeader>
              <CardTitle>Start New RCE Scan</CardTitle>
            </CardHeader>
            <CardContent>
              <form onSubmit={handleScanSubmit} className="space-y-4 max-w-2xl">
                <div className="space-y-2">
                  <label className="label">Target (URL, Domain, or IP)</label>
                  <Input
                    value={scanForm.target}
                    onChange={(e) => setScanForm({...scanForm, target: e.target.value})}
                    placeholder="https://example.com or 192.168.1.1 or example.com"
                    required
                  />
                </div>
                <div className="grid gap-4 md:grid-cols-2">
                  <div className="space-y-2">
                    <label className="label">Target Type</label>
                    <select
                      value={scanForm.target_type}
                      onChange={(e) => setScanForm({...scanForm, target_type: e.target.value as any})}
                      className="input"
                    >
                      <option value="auto">Auto Detect</option>
                      <option value="url">URL</option>
                      <option value="domain">Domain</option>
                      <option value="ip">IP Address</option>
                      <option value="cidr">CIDR Range</option>
                    </select>
                  </div>
                </div>
                <div className="space-y-2">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={scanForm.deep_scan}
                      onChange={(e) => setScanForm({...scanForm, deep_scan: e.target.checked})}
                      className="h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
                    />
                    <span className="text-sm">Deep Scan (more thorough, slower)</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={scanForm.check_known_cves}
                      onChange={(e) => setScanForm({...scanForm, check_known_cves: e.target.checked})}
                      className="h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
                    />
                    <span className="text-sm">Check Known RCE CVEs</span>
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={scanForm.check_bbp_programs}
                      onChange={(e) => setScanForm({...scanForm, check_bbp_programs: e.target.checked})}
                      className="h-4 w-4 rounded border-gray-300 text-primary focus-ring-primary"
                    />
                    <span className="text-sm">Check BBP/VDP Programs</span>
                  </label>
                </div>
                <Button type="submit" loading={scanMutation.isPending} className="w-full sm:w-auto">
                  <Play className="h-4 w-4 mr-2" /> Start RCE Scan
                </Button>
              </form>
            </CardContent>
          </Card>

          {scanResults && (
            <ScanResultsCard results={scanResults} />
          )}
        </TabsContent>

        <TabsContent value="environment">
          <div className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Environment Scanner</CardTitle>
                <p className="text-muted-foreground text-sm">Comprehensive scan for RCE vulnerabilities, CVEs, exposed services, and SSL/TLS issues across multiple targets</p>
              </CardHeader>
              <CardContent>
                <form onSubmit={handleEnvScanSubmit} className="space-y-4">
                  <div className="space-y-2">
                    <label className="label">Targets (one per line - URLs, Domains, IPs, or CIDRs)</label>
                    <textarea
                      value={envScanForm.targets.join('\n')}
                      onChange={(e) => setEnvScanForm({...envScanForm, targets: e.target.value.split('\n').filter(t => t.trim())})}
                      placeholder="https://example.com&#10;192.168.1.1&#10;example.com&#10;10.0.0.0/24"
                      className="input min-h-[120px] font-mono text-sm"
                      required
                    />
                    <p className="text-xs text-muted-foreground">Supports URLs, domains, IP addresses, and CIDR ranges. One target per line.</p>
                  </div>

                  <div className="grid gap-4 md:grid-cols-3">
                    <div className="space-y-2">
                      <label className="label">Output Formats</label>
                      <div className="flex flex-wrap gap-2">
                        {['json', 'html', 'pdf'].map((fmt) => (
                          <label key={fmt} className="flex items-center gap-2 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={envScanForm.output_formats.includes(fmt)}
                              onChange={(e) => setEnvScanForm({
                                ...envScanForm,
                                output_formats: e.target.checked
                                  ? [...envScanForm.output_formats, fmt]
                                  : envScanForm.output_formats.filter(f => f !== fmt)
                              })}
                              className="h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
                            />
                            <span className="text-sm capitalize">{fmt.toUpperCase()}</span>
                          </label>
                        ))}
                      </div>
                    </div>
                    <div className="space-y-2">
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={envScanForm.include_remediation}
                          onChange={(e) => setEnvScanForm({...envScanForm, include_remediation: e.target.checked})}
                          className="h-4 w-4 rounded border-gray-300 text-primary focus:ring-primary"
                        />
                        <span className="text-sm">Include Remediation Guidance</span>
                      </label>
                    </div>
                  </div>

                  <Button type="submit" loading={envScanMutation.isPending} className="w-full sm:w-auto">
                    <Play className="h-4 w-4 mr-2" /> Start Environment Scan
                  </Button>
                </form>
              </CardContent>
            </Card>

            {envScanResults && (
              <EnvScanResultsCard results={envScanResults} />
            )}
          </div>
        </TabsContent>

        <TabsContent value="bbp">
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <CardTitle className="text-xl">Bug Bounty & VDP Programs</CardTitle>
              <Badge variant="outline">{bbpPrograms?.total || 0} programs</Badge>
            </div>
            <Card>
              <CardContent>
                {bbpPrograms?.programs.length === 0 ? (
                  <div className="text-center py-8 text-muted-foreground">No programs loaded</div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Platform</TableHead>
                        <TableHead>Program</TableHead>
                        <TableHead>Scope</TableHead>
                        <TableHead>RCE Relevant</TableHead>
                        <TableHead className="text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {bbpPrograms?.programs.map((program) => (
                        <TableRow key={`${program.platform}-${program.handle}`}>
                          <TableCell>
                            <Badge variant="outline" className="capitalize">{program.platform}</Badge>
                          </TableCell>
                          <TableCell>
                            <div>
                              <p className="font-medium">{program.program_name}</p>
                              <p className="text-sm text-muted-foreground">@{program.handle}</p>
                            </div>
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline">{program.scope.length} assets</Badge>
                          </TableCell>
                          <TableCell>
                            <Badge className={program.rce_relevant ? 'bg-green-100 text-green-800' : 'bg-gray-100 text-gray-800'}>
                              {program.rce_relevant ? 'Yes' : 'No'}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-right">
                            {program.rce_relevant && (
                              <Button
                                variant="outline"
                                size="sm"
                                onClick={() => scanBBPProgram(program.platform, program.handle)}
                              >
                                <Zap className="h-3 w-3 mr-1" /> Scan for RCE
                              </Button>
                            )}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="history">
          <div className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Recent RCE Scans</CardTitle>
              </CardHeader>
              <CardContent>
                {history?.length === 0 ? (
                  <div className="text-center py-8 text-muted-foreground">No RCE scan history</div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Target</TableHead>
                        <TableHead>Type</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Findings</TableHead>
                        <TableHead>Critical</TableHead>
                        <TableHead>High</TableHead>
                        <TableHead>Date</TableHead>
                        <TableHead className="text-right">Actions</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {history?.map((scan: any) => (
                        <TableRow key={scan.scan_id}>
                          <TableCell className="font-medium max-w-xs truncate">{scan.target}</TableCell>
                          <TableCell>
                            <Badge variant="outline">{scan.target_type}</Badge>
                          </TableCell>
                          <TableCell>
                            <Badge className={cn(getStatusColor(scan.status), 'gap-1')}>
                              {getStatusIcon(scan.status)}
                              {scan.status}
                            </Badge>
                          </TableCell>
                          <TableCell>{scan.findings_count}</TableCell>
                          <TableCell>
                            <Badge className="bg-red-100 text-red-800">{scan.critical_count}</Badge>
                          </TableCell>
                          <TableCell>
                            <Badge className="bg-orange-100 text-orange-800">{scan.high_count}</Badge>
                          </TableCell>
                          <TableCell>{formatRelativeTime(scan.created_at)}</TableCell>
                          <TableCell className="text-right">
                            <Button variant="ghost" size="icon" onClick={() => loadScanResults(scan.scan_id)}>
                              <Eye className="h-4 w-4" />
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Environment Scans</CardTitle>
              </CardHeader>
              <CardContent>
                {envHistory?.length === 0 ? (
                  <div className="text-center py-8 text-muted-foreground">No environment scan history</div>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Targets</TableHead>
                        <TableHead>Total</TableHead>
                        <TableHead>Critical</TableHead>
                        <TableHead>High</TableHead>
                        <TableHead>Medium</TableHead>
                        <TableHead>Low</TableHead>
                        <TableHead>Status</TableHead>
                        <TableHead>Date</TableHead>
                        <TableHead className="text-right">Reports</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {envHistory?.map((scan: any) => (
                        <TableRow key={scan.scan_id}>
                          <TableCell className="font-medium max-w-xs truncate">
                            {scan.targets.slice(0, 2).join(', ')}
                            {scan.targets.length > 2 && <span className="text-muted-foreground ml-1">+{scan.targets.length - 2} more</span>}
                          </TableCell>
                          <TableCell>{scan.total_findings}</TableCell>
                          <TableCell>
                            <Badge className="bg-red-100 text-red-800">{scan.critical_findings}</Badge>
                          </TableCell>
                          <TableCell>
                            <Badge className="bg-orange-100 text-orange-800">{scan.high_findings}</Badge>
                          </TableCell>
                          <TableCell>
                            <Badge className="bg-yellow-100 text-yellow-800">
                              {scan.report_paths ? Object.keys(scan.report_paths).filter(k => scan.report_paths[k]).length : 0}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge className="bg-blue-100 text-blue-800">
                              {scan.report_paths ? Object.keys(scan.report_paths).filter(k => scan.report_paths[k]).length : 0}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge className={cn(getStatusColor(scan.status), 'gap-1')}>
                              {getStatusIcon(scan.status)}
                              {scan.status}
                            </Badge>
                          </TableCell>
                          <TableCell>{formatRelativeTime(scan.created_at)}</TableCell>
                          <TableCell className="text-right">
                            <div className="flex items-center justify-end gap-1">
                              {scan.report_paths && Object.entries(scan.report_paths).map(([format, path]) => (
                                path && (
                                  <Button
                                    key={format}
                                    variant="ghost"
                                    size="icon"
                                    onClick={() => window.open(`/api/v1/rce/environment/scan/${scan.scan_id}/report/${format}`, '_blank')}
                                  >
                                    {format === 'json' && <FileText className="h-4 w-4" />}
                                    {format === 'html' && <Globe className="h-4 w-4" />}
                                    {format === 'pdf' && <FileText className="h-4 w-4" />}
                                  </Button>
                                )
                              ))}
                            </div>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="cves">
          <Card>
            <CardHeader>
              <CardTitle>Known High-Severity RCE CVEs</CardTitle>
            </CardHeader>
            <CardContent>
              {cveList?.length === 0 ? (
                <div className="text-center py-8 text-muted-foreground">No CVE data available</div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>CVE ID</TableHead>
                      <TableHead>Title</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>CVSS</TableHead>
                      <TableHead>Exploit</TableHead>
                      <TableHead>Published</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {cveList?.map((cve: any) => (
                      <TableRow key={cve.cve_id}>
                        <TableCell>
                          <code className="font-mono">{cve.cve_id}</code>
                        </TableCell>
                        <TableCell className="max-w-md truncate">{cve.title}</TableCell>
                        <TableCell>
                          <Badge className={getSeverityColor(cve.severity)}>{cve.severity}</Badge>
                        </TableCell>
                        <TableCell>
                          <span className={cve.cvss_score >= 9 ? 'text-red-600' : cve.cvss_score >= 7 ? 'text-orange-600' : 'text-yellow-600'} font-medium>
                            {cve.cvss_score?.toFixed(1)}
                          </span>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline" className={cve.exploit_status === 'active_exploitation' ? 'bg-red-100 text-red-800' : cve.exploit_status === 'exploit_available' ? 'bg-orange-100 text-orange-800' : ''}>
                            {cve.exploit_status?.replace('_', ' ') || 'Unknown'}
                          </Badge>
                        </TableCell>
                        <TableCell>{cve.published_at ? formatRelativeTime(cve.published_at) : 'N/A'}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  )
}

function EnvScanResultsCard({ results }: { results: EnvironmentScanResponse }) {
  const statusColors = {
    pending: 'bg-yellow-100 text-yellow-800',
    running: 'bg-blue-100 text-blue-800',
    completed: 'bg-green-100 text-green-800',
    failed: 'bg-red-100 text-red-800',
    cancelled: 'bg-gray-100 text-gray-800',
  }

  const getSeverityColor = (severity: FindingSeverity) => {
    const colors: Record<FindingSeverity, string> = {
      critical: 'bg-red-100 text-red-800',
      high: 'bg-orange-100 text-orange-800',
      medium: 'bg-yellow-100 text-yellow-800',
      low: 'bg-blue-100 text-blue-800',
      info: 'bg-gray-100 text-gray-800',
    }
    return colors[severity] || 'bg-gray-100 text-gray-800'
  }

  const downloadReport = async (format: string, scanId: string) => {
    try {
      const response = await api.get(`/rce/environment/scan/${scanId}/report/${format}`, { responseType: 'blob' })
      const blob = new Blob([response.data])
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `environment_scan_${scanId.slice(0,8)}.${format}`
      a.click()
      window.URL.revokeObjectURL(url)
    } catch (error) {
      toast.error(`Failed to download ${format.toUpperCase()} report`)
    }
  }

  return (
    <Card className="mt-4">
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle>Environment Scan Results</CardTitle>
          <div className="flex items-center gap-2">
            <Badge className={statusColors[results.findings.length > 0 ? 'completed' : 'completed'] || 'bg-gray-100 text-gray-800'}>
              {results.findings.length > 0 ? 'Completed' : 'No Findings'}
            </Badge>
            <div className="flex gap-1">
              {Object.entries(results.report_paths).map(([format, path]) => (
                path && (
                  <Button
                    key={format}
                    variant="outline"
                    size="sm"
                    onClick={() => downloadReport(format, results.scan_id)}
                  >
                    {format === 'json' && <FileText className="h-3 w-3 mr-1" />}
                    {format === 'html' && <Globe className="h-3 w-3 mr-1" />}
                    {format === 'pdf' && <FileText className="h-3 w-3 mr-1" />}
                    {format.toUpperCase()}
                  </Button>
                )
              ))}
            </div>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <div className="grid gap-4 md:grid-cols-6 mb-4">
          <div className="p-4 bg-muted rounded-lg">
            <p className="text-sm text-muted-foreground">Targets</p>
            <p className="text-2xl font-bold">{results.targets.length}</p>
          </div>
          <div className="p-4 bg-red-50 dark:bg-red-900/20 rounded-lg">
            <p className="text-sm text-muted-foreground">Critical</p>
            <p className="text-2xl font-bold text-red-600">{results.stats.critical}</p>
          </div>
          <div className="p-4 bg-orange-50 dark:bg-orange-900/20 rounded-lg">
            <p className="text-sm text-muted-foreground">High</p>
            <p className="text-2xl font-bold text-orange-600">{results.stats.high}</p>
          </div>
          <div className="p-4 bg-yellow-50 dark:bg-yellow-900/20 rounded-lg">
            <p className="text-sm text-muted-foreground">Medium</p>
            <p className="text-2xl font-bold text-yellow-600">{results.stats.medium}</p>
          </div>
          <div className="p-4 bg-blue-50 dark:bg-blue-900/20 rounded-lg">
            <p className="text-sm text-muted-foreground">Low</p>
            <p className="text-2xl font-bold text-blue-600">{results.stats.low}</p>
          </div>
          <div className="p-4 bg-gray-50 dark:bg-gray-900/20 rounded-lg">
            <p className="text-sm text-muted-foreground">Info</p>
            <p className="text-2xl font-bold text-gray-600">{results.stats.info}</p>
          </div>
        </div>

        <div className="grid gap-4 md:grid-cols-4 mb-4">
          {results.targets.map((target, idx) => (
            <div key={idx} className="p-3 bg-muted rounded-lg">
              <p className="text-xs text-muted-foreground">Target {idx + 1}</p>
              <code className="text-sm truncate block">{target.target}</code>
              <p className="text-xs text-muted-foreground capitalize">{target.target_type}</p>
            </div>
          ))}
        </div>

        {results.findings.length > 0 && (
          <div className="space-y-2 max-h-[500px] overflow-y-auto">
            {results.findings.map((finding) => (
              <div
                key={finding.id}
                className="p-4 bg-card border border-border rounded-lg hover:border-primary/50 transition-colors"
              >
                <div className="flex items-start justify-between gap-4">
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap mb-2">
                      <span className="font-medium">{finding.title}</span>
                      {getCategoryIcon(finding.category)}
                      <Badge className={getSeverityColor(finding.severity)}>{finding.severity}</Badge>
                      {finding.cve_id && (
                        <Badge variant="outline" className="text-xs">
                          <code>{finding.cve_id}</code>
                        </Badge>
                      )}
                      <Badge variant="outline" className="text-xs capitalize">{finding.category}</Badge>
                      <span className="text-xs text-muted-foreground">CVSS: {finding.cvss_score.toFixed(1)}</span>
                    </div>
                    <p className="text-sm text-muted-foreground mb-2">{finding.description}</p>
                    <div className="flex items-center gap-2 text-xs text-muted-foreground">
                      <code className="bg-muted px-1 rounded">{finding.target}</code>
                      <span>{finding.target_type}</span>
                      <span>•</span>
                      <span>{formatRelativeTime(finding.discovered_at)}</span>
                    </div>
                  </div>
                </div>
                {finding.remediation && (
                  <div className="mt-3 p-3 bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 rounded-lg">
                    <p className="text-xs font-medium text-green-800 dark:text-green-400 mb-1">Remediation:</p>
                    <p className="text-sm text-green-700 dark:text-green-300">{finding.remediation}</p>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {results.findings.length === 0 && (
          <div className="text-center py-12 text-muted-foreground">
            <Shield className="h-16 w-16 mx-auto mb-4 text-muted-foreground/50" />
            <p className="text-lg">No security issues found</p>
            <p className="text-sm">The scanned targets appear to be clean based on passive analysis.</p>
          </div>
        )}
      </CardContent>
    </Card>
  )
}

function ScanResultsCard({ results }: { results: RCEScanResponse }) {
  const statusColors = {
    pending: 'bg-yellow-100 text-yellow-800',
    running: 'bg-blue-100 text-blue-800',
    completed: 'bg-green-100 text-green-800',
    failed: 'bg-red-100 text-red-800',
    cancelled: 'bg-gray-100 text-gray-800',
  }

  return (
    <Card className="mt-4">
      <CardHeader>
        <div className="flex items-center justify-between">
          <CardTitle>Scan Results: {results.target}</CardTitle>
          <Badge className={statusColors[results.status as keyof typeof statusColors] || 'bg-gray-100 text-gray-800'}>
            {results.status}
          </Badge>
        </div>
      </CardHeader>
      <CardContent>
        <div className="grid gap-4 md:grid-cols-4 mb-4">
          <div className="p-4 bg-muted rounded-lg">
            <p className="text-sm text-muted-foreground">Total Findings</p>
            <p className="text-2xl font-bold">{results.total_findings}</p>
          </div>
          <div className="p-4 bg-red-50 dark:bg-red-900/20 rounded-lg">
            <p className="text-sm text-muted-foreground">Critical</p>
            <p className="text-2xl font-bold text-red-600">{results.critical_findings}</p>
          </div>
          <div className="p-4 bg-orange-50 dark:bg-orange-900/20 rounded-lg">
            <p className="text-sm text-muted-foreground">High</p>
            <p className="text-2xl font-bold text-orange-600">{results.high_findings}</p>
          </div>
          <div className="p-4 bg-muted rounded-lg">
            <p className="text-sm text-muted-foreground">Scan Time</p>
            <p className="text-2xl font-bold">
              {results.completed_at
                ? Math.round((new Date(results.completed_at).getTime() - new Date(results.started_at).getTime()) / 1000) + 's'
                : 'Running...'
            }
            </p>
          </div>
        </div>

        {results.findings.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Type</TableHead>
                <TableHead>CVE</TableHead>
                <TableHead>Severity</TableHead>
                <TableHead>CVSS</TableHead>
                <TableHead>Exploit</TableHead>
                <TableHead>Details</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {results.findings.map((finding) => (
                <TableRow key={`${finding.target}-${finding.vulnerability_type}`}>
                  <TableCell className="font-medium">{finding.vulnerability_type}</TableCell>
                  <TableCell>{finding.cve_id || 'N/A'}</TableCell>
                  <TableCell><Badge className={getSeverityColor(finding.severity)}>{finding.severity}</Badge></TableCell>
                  <TableCell>{finding.cvss_score.toFixed(1)}</TableCell>
                  <TableCell>
                    {finding.exploit_available && <CheckCircle className="h-4 w-4 text-green-500" />}
                  </TableCell>
                  <TableCell className="max-w-xs truncate">{finding.description}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}

        {results.findings.length === 0 && results.status === 'completed' && (
          <div className="text-center py-8 text-muted-foreground">
            <Shield className="h-12 w-12 mx-auto mb-4 text-muted-foreground/50" />
            <p>No RCE vulnerabilities found</p>
          </div>
        )}
      </CardContent>
    </Card>
  )
}

async function scanBBPProgram(platform: string, handle: string) {
  try {
    await api.post('/rce/bbp/scan-program/' + platform + '/' + handle + '?deep_scan=true')
    toast.success('BBP RCE scan started')
  } catch (error: any) {
    toast.error(error.response?.data?.error || 'Failed to start BBP scan')
  }
}

async function loadScanResults(scanId: string) {
  try {
    await api.get('/rce/scan/' + scanId)
    // Would need state management to display this
  } catch (error) {
    toast.error('Failed to load scan results')
  }
}
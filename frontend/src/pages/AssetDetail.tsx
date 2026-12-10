import { useParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api } from '../hooks/api'
import { ArrowLeft, Shield, AlertTriangle, Clock, Globe, Edit } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Badge } from '../components/ui/Badge'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/Table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '../components/ui/Tabs'
import { formatDateTime, getSeverityColor, getStatusColor } from '../utils/cn'
import { Asset, Vulnerability } from '../types'
import { useNavigate } from 'react-router-dom'

export function AssetDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()

  const { data: asset, isLoading } = useQuery({
    queryKey: ['asset', id],
    queryFn: async () => {
      const res = await api.get<Asset>(`/assets/${id}`)
      return res.data
    },
    enabled: !!id,
  })

  const { data: vulnerabilities } = useQuery({
    queryKey: ['asset-vulnerabilities', id],
    queryFn: async () => {
      const res = await api.get<{ vulnerabilities: Vulnerability[] }>(`/assets/${id}/vulnerabilities`)
      return res.data.vulnerabilities || []
    },
    enabled: !!id,
  })

  const { data: scans } = useQuery({
    queryKey: ['asset-scans', id],
    queryFn: async () => {
      const res = await api.get<{ scans: any[] }>(`/assets/${id}/scans`)
      return res.data.scans || []
    },
    enabled: !!id,
  })

  if (isLoading) {
    return (
      <div className="flex justify-center py-12">
        <div className="animate-spin rounded-full h-8 w-8 border-4 border-primary border-t-transparent" />
      </div>
    )
  }

  if (!asset) {
    return (
      <div className="flex justify-center py-12">
        <p className="text-muted-foreground">Asset not found</p>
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
          <h1 className="text-3xl font-bold tracking-tight">{asset.name}</h1>
          <p className="text-muted-foreground">{asset.value}</p>
        </div>
        <div className="flex-1" />
        <div className="flex items-center gap-2">
          <Badge variant="outline">{asset.type.replace('_', ' ')}</Badge>
          <Badge className={getSeverityColor(asset.criticality)}>{asset.criticality}</Badge>
          <Badge className={getStatusColor(asset.status)}>{asset.status}</Badge>
        </div>
        <Button variant="outline"><Edit className="h-4 w-4 mr-2" /> Edit</Button>
      </div>

      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Risk Score</CardTitle>
            <Shield className="h-4 w-4 text-purple-500" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold">
              {asset.risk_score.toFixed(1)}/10
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Vulnerabilities</CardTitle>
            <AlertTriangle className="h-4 w-4 text-orange-500" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold text-red-600">{asset.vulnerabilities_count}</div>
            <p className="text-sm text-muted-foreground">{asset.critical_vulnerabilities} critical, {asset.open_vulnerabilities} open</p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Last Seen</CardTitle>
            <Clock className="h-4 w-4 text-blue-500" />
          </CardHeader>
          <CardContent>
            <div className="text-sm">{formatDateTime(asset.last_seen)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Scan Status</CardTitle>
            <Globe className="h-4 w-4 text-green-500" />
          </CardHeader>
          <CardContent>
            <Badge variant="outline">{asset.scan_status}</Badge>
            {asset.last_scanned && <p className="text-sm text-muted-foreground mt-1">Last scanned: {formatDateTime(asset.last_scanned)}</p>}
          </CardContent>
        </Card>
      </div>

      <Tabs defaultValue="overview" className="space-y-4">
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="vulnerabilities">Vulnerabilities ({asset.vulnerabilities_count})</TabsTrigger>
          <TabsTrigger value="scans">Scans</TabsTrigger>
          <TabsTrigger value="details">Details</TabsTrigger>
        </TabsList>

        <TabsContent value="overview">
          <div className="grid gap-4 md:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle>Description</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-muted-foreground">{asset.description || 'No description provided'}</p>
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle>Metadata</CardTitle>
              </CardHeader>
              <CardContent>
                <dl className="space-y-2 text-sm">
                  <div className="flex justify-between"><dt className="text-muted-foreground">Parent Asset</dt><dd>{asset.parent_id || 'None'}</dd></div>
                  <div className="flex justify-between"><dt className="text-muted-foreground">Organization</dt><dd>{asset.organization_id}</dd></div>
                  <div className="flex justify-between"><dt className="text-muted-foreground">Discovered</dt><dd>{formatDateTime(asset.discovered_at)}</dd></div>
                  <div className="flex justify-between"><dt className="text-muted-foreground">Created</dt><dd>{formatDateTime(asset.created_at)}</dd></div>
                  <div className="flex justify-between"><dt className="text-muted-foreground">Updated</dt><dd>{formatDateTime(asset.updated_at)}</dd></div>
                </dl>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="vulnerabilities">
          <Card>
            <CardContent>
              {vulnerabilities?.length === 0 ? (
                <div className="text-center py-8 text-muted-foreground">No vulnerabilities found for this asset</div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>CVE ID</TableHead>
                      <TableHead>Title</TableHead>
                      <TableHead>Severity</TableHead>
                      <TableHead>CVSS</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Discovered</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {vulnerabilities?.map((vuln) => (
                      <TableRow key={vuln.id}>
                        <TableCell>{vuln.cve_id || 'N/A'}</TableCell>
                        <TableCell className="max-w-xs truncate">{vuln.title}</TableCell>
                        <TableCell><Badge className={getSeverityColor(vuln.severity)}>{vuln.severity}</Badge></TableCell>
                        <TableCell>{vuln.cvss_score?.toFixed(1) || 'N/A'}</TableCell>
                        <TableCell><Badge className={getStatusColor(vuln.status)}>{vuln.status}</Badge></TableCell>
                        <TableCell>{formatDateTime(vuln.discovered_at)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="scans">
          <Card>
            <CardContent>
              {scans?.length === 0 ? (
                <div className="text-center py-8 text-muted-foreground">No scans found for this asset</div>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Name</TableHead>
                      <TableHead>Types</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Progress</TableHead>
                      <TableHead>Started</TableHead>
                      <TableHead>Completed</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {scans?.map((scan) => (
                      <TableRow key={scan.id}>
                        <TableCell className="font-medium">{scan.name}</TableCell>
                        <TableCell>{scan.scan_types.join(', ')}</TableCell>
                        <TableCell><Badge className={getStatusColor(scan.status)}>{scan.status}</Badge></TableCell>
                        <TableCell>{scan.progress}%</TableCell>
                        <TableCell>{scan.started_at ? formatDateTime(scan.started_at) : '-'}</TableCell>
                        <TableCell>{scan.completed_at ? formatDateTime(scan.completed_at) : '-'}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="details">
          <Card>
            <CardHeader>
              <CardTitle>Tags</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-2">
                {asset.tags.length > 0 ? (
                  asset.tags.map((tag) => <Badge key={tag} variant="outline">{tag}</Badge>)
                ) : (
                  <span className="text-muted-foreground">No tags</span>
                )}
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Raw Metadata</CardTitle>
            </CardHeader>
            <CardContent>
              <pre className="text-sm bg-muted p-4 rounded overflow-auto max-h-96">
                {JSON.stringify(asset.metadata, null, 2)}
              </pre>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  )
}
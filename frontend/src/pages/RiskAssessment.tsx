import { useQuery } from '@tanstack/react-query'
import { api } from '../hooks/api'
import { Shield, AlertTriangle, TrendingUp, TrendingDown, Server, BarChart3 } from 'lucide-react'
import { Card, CardContent, CardHeader, CardTitle } from '../components/ui/Card'
import { Badge } from '../components/ui/Badge'
import { Button } from '../components/ui/Button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../components/ui/Table'
import { getRiskLevelColor, getSeverityColor, formatRelativeTime, formatNumber, cn } from '../utils/cn'
import { PortfolioRisk, RiskLevel, RiskTrend } from '../types'

export function RiskAssessment() {
  const { data: portfolio, isLoading } = useQuery({
    queryKey: ['portfolio-risk'],
    queryFn: async () => {
      const res = await api.get<PortfolioRisk>('/risk/portfolio')
      return res.data
    },
  })

  const riskLevelColors: Record<RiskLevel, string> = {
    critical: 'bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400',
    high: 'bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-400',
    medium: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-400',
    low: 'bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-400',
    none: 'bg-gray-100 text-gray-800 dark:bg-gray-900/30 dark:text-gray-400',
  }

  const trendIcons = {
    increasing: <TrendingUp className="h-4 w-4 text-red-500" />,
    decreasing: <TrendingDown className="h-4 w-4 text-green-500" />,
    stable: <span className="h-4 w-4 text-gray-500">−</span>,
  }

  if (isLoading) {
    return (
      <div className="flex justify-center py-12">
        <div className="animate-spin rounded-full h-8 w-8 border-4 border-primary border-t-transparent" />
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">Risk Assessment</h1>
          <p className="text-muted-foreground mt-1">Portfolio risk overview and asset risk scoring</p>
        </div>
        <Button><BarChart3 className="h-4 w-4 mr-2" /> Generate Report</Button>
      </div>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Overall Risk Score</CardTitle>
            <Shield className="h-4 w-4 text-purple-500" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold">{portfolio?.overall_score?.toFixed(1) || '0.0'}/10</div>
            <Badge className={riskLevelColors[portfolio?.overall_level || 'none']} mt-2>
              {portfolio?.overall_level || 'none'}
            </Badge>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Total Assets</CardTitle>
            <Server className="h-4 w-4 text-blue-500" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold">{portfolio?.total_assets || 0}</div>
            <p className="text-sm text-muted-foreground">{portfolio?.assets_at_risk || 0} at risk</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Critical Assets</CardTitle>
            <AlertTriangle className="h-4 w-4 text-red-500" />
          </CardHeader>
          <CardContent>
            <div className="text-3xl font-bold text-red-600">{portfolio?.critical_assets || 0}</div>
            <p className="text-sm text-muted-foreground">{portfolio?.high_risk_assets || 0} high risk</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Risk Trend</CardTitle>
            <BarChart3 className="h-4 w-4 text-green-500" />
          </CardHeader>
          <CardContent>
            <div className="flex items-center gap-2">
              {trendIcons[portfolio?.risk_trend || 'stable']}
              <Badge variant={portfolio?.risk_trend === 'increasing' ? 'destructive' : portfolio?.risk_trend === 'decreasing' ? 'default' : 'secondary'}>
                {portfolio?.risk_trend || 'stable'}
              </Badge>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Risk by Criticality</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-3">
              {Object.entries(portfolio?.by_criticality || {}).map(([criticality, count]) => (
                <div key={criticality} className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Badge className={riskLevelColors[criticality as RiskLevel]}>{criticality}</Badge>
                  </div>
                  <span className="font-medium">{count} assets</span>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Risk by Asset Type</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="space-y-3">
              {Object.entries(portfolio?.by_type || {}).map(([type, count]) => (
                <div key={type} className="flex items-center justify-between">
                  <span className="capitalize">{type.replace('_', ' ')}</span>
                  <span className="font-medium">{count} assets</span>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Top 10 At-Risk Assets</CardTitle>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Asset</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Risk Score</TableHead>
                <TableHead>Risk Level</TableHead>
                <TableHead>Vulnerabilities</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {portfolio?.top_risks?.map((asset: any) => (
                <TableRow key={asset.asset_id}>
                  <TableCell>
                    <p className="font-medium">{asset.asset_name}</p>
                    <p className="text-sm text-muted-foreground">{asset.asset_value}</p>
                  </TableCell>
                  <TableCell>Asset</TableCell>
                  <TableCell>
                    <span className={asset.risk_score >= 7 ? 'text-red-600' : asset.risk_score >= 4 ? 'text-yellow-600' : 'text-green-600'} font-medium>
                      {asset.risk_score.toFixed(1)}
                    </span>
                  </TableCell>
                  <TableCell>
                    <Badge className={getRiskLevelColor(asset.risk_level)}>{asset.risk_level}</Badge>
                  </TableCell>
                  <TableCell>
                    {asset.critical_vulns > 0 && <Badge className="bg-red-100 text-red-800">{asset.critical_vulns} Critical</Badge>}
                    {asset.high_vulns > 0 && <Badge className="bg-orange-100 text-orange-800 ml-1">{asset.high_vulns} High</Badge>}
                  </TableCell>
                </TableRow>
              ))}
              {(!portfolio?.top_risks || portfolio.top_risks.length === 0) && (
                <TableRow>
                  <TableCell colSpan={5} className="text-center py-8 text-muted-foreground">
                    No risk data available. Run a risk calculation to populate.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  )
}
import { useQuery } from '@tanstack/react-query'
import { api } from '../hooks/api'
import {
  Server,
  AlertTriangle,
  Shield,
  Activity,
  TrendingUp,
  TrendingDown,
  Clock,
} from 'lucide-react'
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from '../components/ui/Card'
import {
  Badge,
} from '../components/ui/Badge'
import {
  formatNumber,
  getSeverityColor,
  getRiskLevelColor,
  cn,
} from '../utils/cn'
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from 'recharts'

interface Stats {
  total_assets: number
  total_vulnerabilities: number
  critical_vulns: number
  high_vulns: number
  assets_at_risk: number
  overall_risk_score: number
  risk_trend: string
  recent_scans: number
}

interface TrendData {
  date: string
  assets: number
  vulnerabilities: number
  risk_score: number
}

export function Dashboard() {
  const { data: stats, isLoading: statsLoading } = useQuery({
    queryKey: ['dashboard-stats'],
    queryFn: async () => {
      const [assetsRes, vulnsRes, riskRes] = await Promise.all([
        api.get('/assets?page_size=1'),
        api.get('/vulnerabilities?page_size=1'),
        api.get('/risk/portfolio'),
      ])
      return {
        total_assets: assetsRes.data.total,
        total_vulnerabilities: vulnsRes.data.total,
        critical_vulns: vulnsRes.data.by_severity?.critical || 0,
        high_vulns: vulnsRes.data.by_severity?.high || 0,
        assets_at_risk: riskRes.data.assets_at_risk,
        overall_risk_score: riskRes.data.overall_score,
        risk_trend: riskRes.data.risk_trend,
        recent_scans: 0,
      }
    },
  })

  const { data: trendData } = useQuery({
    queryKey: ['dashboard-trends'],
    queryFn: async () => {
      const res = await api.get('/risk/report?days=30')
      return res.data.trend_data || []
    },
  })

  const statCards = [
    {
      name: 'Total Assets',
      value: stats?.total_assets || 0,
      icon: Server,
      color: 'text-blue-500',
      bgColor: 'bg-blue-100 dark:bg-blue-900/30',
    },
    {
      name: 'Vulnerabilities',
      value: stats?.total_vulnerabilities || 0,
      icon: AlertTriangle,
      color: 'text-orange-500',
      bgColor: 'bg-orange-100 dark:bg-orange-900/30',
    },
    {
      name: 'Critical Issues',
      value: stats?.critical_vulns || 0,
      icon: Shield,
      color: 'text-red-500',
      bgColor: 'bg-red-100 dark:bg-red-900/30',
    },
    {
      name: 'Risk Score',
      value: stats?.overall_risk_score?.toFixed(1) || '0.0',
      icon: Activity,
      color: 'text-purple-500',
      bgColor: 'bg-purple-100 dark:bg-purple-900/30',
    },
  ]

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">Dashboard</h1>
          <p className="text-muted-foreground mt-1">Overview of your security posture</p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant="outline" className="gap-1">
            <Clock className="h-3 w-3" />
            Last updated: Just now
          </Badge>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        {statCards.map((stat) => (
          <Card key={stat.name}>
            <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
              <CardTitle className="text-sm font-medium">{stat.name}</CardTitle>
              <stat.icon className={cn('h-4 w-4', stat.color)} />
            </CardHeader>
            <CardContent>
              <div className="text-2xl font-bold">{formatNumber(stat.value)}</div>
              {stat.name === 'Risk Score' && stats && (
                <div className="flex items-center gap-2 mt-1">
                  <Badge
                    variant={stats.risk_trend === 'increasing' ? 'destructive' : stats.risk_trend === 'decreasing' ? 'default' : 'secondary'}
                    className="gap-1"
                  >
                    {stats.risk_trend === 'increasing' ? <TrendingUp className="h-3 w-3" /> : stats.risk_trend === 'decreasing' ? <TrendingDown className="h-3 w-3" /> : null}
                    {stats.risk_trend}
                  </Badge>
                </div>
              )}
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Risk Trend (30 Days)</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trendData || []}>
                  <defs>
                    <linearGradient id="riskGradient" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#0ea5e9" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="#0ea5e9" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" className="stroke-muted" />
                  <XAxis dataKey="date" className="text-xs" tick={{ fill: 'currentColor' }} />
                  <YAxis className="text-xs" tick={{ fill: 'currentColor' }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'hsl(var(--card))',
                      border: '1px solid hsl(var(--border))',
                      borderRadius: '8px',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="risk_score"
                    stroke="#0ea5e9"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#riskGradient)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Vulnerability Severity Distribution</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="h-64 flex items-center justify-center">
              <SeverityDistributionChart stats={stats} />
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Top At-Risk Assets</CardTitle>
          </CardHeader>
          <CardContent>
            <TopRiskAssets />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Quick Actions</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <QuickAction
              icon={Server}
              title="Add Asset"
              description="Register a new asset for monitoring"
              href="/assets"
            />
            <QuickAction
              icon={Activity}
              title="Start Scan"
              description="Initiate a new security scan"
              href="/scans"
            />
            <QuickAction
              icon={AlertTriangle}
              title="View Vulnerabilities"
              description="Review and triage vulnerabilities"
              href="/vulnerabilities"
            />
            <QuickAction
              icon={Shield}
              title="Risk Report"
              description="Generate a comprehensive risk report"
              href="/risk"
            />
          </CardContent>
        </Card>
      </div>
    </div>
  )
}

function SeverityDistributionChart({ stats }: { stats: Stats | undefined }) {
  const data = [
    { name: 'Critical', value: stats?.critical_vulns || 0, color: '#ef4444' },
    { name: 'High', value: stats?.high_vulns || 0, color: '#f97316' },
    { name: 'Medium', value: (stats?.total_vulnerabilities || 0) - (stats?.critical_vulns || 0) - (stats?.high_vulns || 0), color: '#eab308' },
    { name: 'Low', value: 0, color: '#3b82f6' },
  ].filter((d) => d.value > 0)

  const total = data.reduce((sum, d) => sum + d.value, 0)

  return (
    <div className="w-full max-w-xs">
      <div className="relative w-48 h-48 mx-auto">
        <svg viewBox="0 0 100 100">
          {data.map((entry, index) => {
            const percentage = total > 0 ? (entry.value / total) * 100 : 0
            const strokeDasharray = `${percentage} ${100 - percentage}`
            const rotation = data.slice(0, index).reduce((acc, d) => acc + (total > 0 ? (d.value / total) * 360 : 0), 0)
            return (
              <circle
                key={entry.name}
                cx="50"
                cy="50"
                r="40"
                fill="none"
                stroke={entry.color}
                strokeWidth="12"
                strokeDasharray={strokeDasharray}
                strokeLinecap="round"
                transform={`rotate(${-90 + rotation} 50 50)`}
                style={{ transition: 'stroke-dasharray 500ms ease-out' }}
              />
            )
          })}
        </svg>
      </div>
      <div className="mt-4 space-y-2">
        {data.map((entry) => (
          <div key={entry.name} className="flex items-center gap-2">
            <div
              className="h-3 w-3 rounded-full"
              style={{ backgroundColor: entry.color }}
            />
            <span className="text-sm font-medium capitalize">{entry.name}</span>
            <span className="text-sm text-muted-foreground ml-auto">{entry.value}</span>
            <span className="text-sm text-muted-foreground">
              {total > 0 ? `${((entry.value / total) * 100).toFixed(1)}%` : '0%'}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}

function TopRiskAssets() {
  return (
    <div className="space-y-3">
      <p className="text-sm text-muted-foreground text-center py-8">
        Risk data will appear here after running scans
      </p>
    </div>
  )
}

function QuickAction({ icon: Icon, title, description, href }: { icon: React.ComponentType<{ className?: string }>, title: string, description: string, href: string }) {
  return (
    <a
      href={href}
      className="flex items-center gap-3 p-3 rounded-lg border border-border hover:bg-accent transition-colors"
    >
      <div className="h-10 w-10 rounded-lg bg-primary/10 flex items-center justify-center">
        <Icon className="h-5 w-5 text-primary" />
      </div>
      <div className="flex-1 min-w-0">
        <p className="text-sm font-medium truncate">{title}</p>
        <p className="text-xs text-muted-foreground truncate">{description}</p>
      </div>
    </a>
  )
}
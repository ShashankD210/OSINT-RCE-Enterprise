import { Link } from 'react-router-dom'
import { Home, RotateCcw } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Card, CardContent } from '../components/ui/Card'
import { cn } from '../utils/cn'

export function NotFound() {
  return (
    <div className="flex min-h-[60vh] items-center justify-center">
      <Card className="w-full max-w-md text-center">
        <CardContent className="py-12">
          <h1 className="text-9xl font-bold text-muted-foreground/50">404</h1>
          <h2 className="mt-4 text-2xl font-semibold">Page Not Found</h2>
          <p className="mt-2 text-muted-foreground">
            Sorry, we couldn't find the page you're looking for. It might have been moved or doesn't exist.
          </p>
          <div className="mt-6 flex gap-4 justify-center">
            <Button variant="outline" onClick={() => window.history.back()}>
              <RotateCcw className="h-4 w-4 mr-2" />
              Go Back
            </Button>
            <Link to="/dashboard" className={cn(
              'inline-flex items-center justify-center rounded-md text-sm font-medium transition-colors',
              'h-10 px-4 py-2',
              'bg-primary text-primary-foreground hover:bg-primary/90'
            )}>
              <Home className="h-4 w-4 mr-2" />
              Dashboard
            </Link>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
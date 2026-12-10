import { forwardRef, InputHTMLAttributes } from 'react'
import { cn } from '../../utils/cn'

export interface SwitchProps extends InputHTMLAttributes<HTMLInputElement> {
  onCheckedChange?: (checked: boolean) => void
}

export const Switch = forwardRef<HTMLInputElement, SwitchProps>(
  ({ className, checked, onCheckedChange, disabled, ...props }, ref) => (
    <div className="relative inline-flex items-center">
      <input
        ref={ref}
        type="checkbox"
        role="switch"
        checked={checked}
        onChange={(e) => onCheckedChange?.(e.target.checked)}
        disabled={disabled}
        className={cn(
          'peer h-6 w-11 appearance-none rounded-full border border-input bg-background transition-colors',
          'checked:bg-primary checked:border-primary',
          'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2',
          'disabled:cursor-not-allowed disabled:opacity-50',
          className
        )}
        {...props}
      />
      <span className={cn(
        'pointer-events-none absolute left-1 top-1/2 -translate-y-1/2 h-4 w-4 rounded-full bg-background shadow-lg transition-transform',
        'peer-checked:translate-x-5',
        'peer-focus-visible:ring-2 peer-focus-visible:ring-ring peer-focus-visible:ring-offset-2'
      )} />
    </div>
  )
)
Switch.displayName = 'Switch'
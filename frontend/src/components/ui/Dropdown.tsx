import { forwardRef, ReactNode, HTMLAttributes, useRef, useEffect, useState } from 'react'
import { cn } from '../../utils/cn'

export interface DropdownItem {
  label: string
  value: string
  icon?: ReactNode
  disabled?: boolean
  danger?: boolean
}

export interface DropdownProps extends Omit<HTMLAttributes<HTMLDivElement>, 'onSelect'> {
  trigger: ReactNode
  items: DropdownItem[]
  onSelect: (value: string) => void
  align?: 'left' | 'right'
  closeOnSelect?: boolean
}

export const Dropdown = forwardRef<HTMLDivElement, DropdownProps>(
  ({ className, trigger, items, onSelect, align = 'right', closeOnSelect = true, ...props }, _ref) => {
    const [isOpen, setIsOpen] = useState(false)
    const dropdownRef = useRef<HTMLDivElement>(null)

    useEffect(() => {
      const handleClickOutside = (event: MouseEvent) => {
        if (dropdownRef.current && !dropdownRef.current.contains(event.target as Node)) {
          setIsOpen(false)
        }
      }

      document.addEventListener('mousedown', handleClickOutside)
      return () => document.removeEventListener('mousedown', handleClickOutside)
    }, [])

    return (
      <div ref={dropdownRef} className={cn('relative inline-block', className)} {...props}>
        <div
          onClick={() => setIsOpen(!isOpen)}
          className="inline-flex items-center"
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault()
              setIsOpen(!isOpen)
            }
            if (e.key === 'Escape') setIsOpen(false)
          }}
        >
          {trigger}
        </div>

        {isOpen && (
          <div
            className={cn(
              'absolute z-50 mt-2 min-w-[160px] rounded-md border bg-popover p-1 shadow-lg',
              align === 'right' ? 'right-0' : 'left-0'
            )}
            role="menu"
          >
            {items.map((item) => (
              <button
                key={item.value}
                onClick={() => {
                  onSelect(item.value)
                  if (closeOnSelect) setIsOpen(false)
                }}
                disabled={item.disabled}
                role="menuitem"
                className={cn(
                  'flex w-full items-center gap-2 rounded-sm px-2 py-1.5 text-sm transition-colors',
                  'focus:outline-none focus:bg-accent focus:text-accent-foreground',
                  'disabled:pointer-events-none disabled:opacity-50',
                  item.danger ? 'text-destructive' : 'text-foreground'
                )}
              >
                {item.icon}
                <span className="flex-1 truncate">{item.label}</span>
              </button>
            ))}
          </div>
        )}
      </div>
    )
  }
)
Dropdown.displayName = 'Dropdown'
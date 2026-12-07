import { Button } from '@mantine/core'
import { notifications } from '@mantine/notifications'

/** Says a change was saved, with the button that undoes it. */
export function savedWithUndo(message: string, undo: () => void): void {
  const id = `saved-${String(Date.now())}`
  notifications.show({
    id,
    color: 'brass',
    autoClose: 7_000,
    message: (
      <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
        <span style={{ flex: 1 }}>{message}</span>
        <Button
          size="compact-sm"
          variant="subtle"
          onClick={() => {
            notifications.hide(id)
            undo()
          }}
        >
          Undo
        </Button>
      </div>
    ),
  })
}

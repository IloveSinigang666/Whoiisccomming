import { Component, ReactNode } from 'react'

interface Props {
  children: ReactNode
  fallback: ReactNode
}

interface State {
  failed: boolean
}

/** Keeps one broken subtree (e.g. the map) from killing the whole app. */
export default class ErrorBoundary extends Component<Props, State> {
  state: State = { failed: false }

  static getDerivedStateFromError(): State {
    return { failed: true }
  }

  componentDidCatch(err: Error) {
    // visible in console for diagnosis, invisible to the UI
    console.error('[map] error boundary caught:', err)
  }

  render() {
    if (this.state.failed) return this.props.fallback
    return this.props.children
  }
}

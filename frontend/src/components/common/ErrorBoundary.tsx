import React from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

interface ErrorBoundaryProps {
  children: React.ReactNode;
  moduleName?: string;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error: unknown): ErrorBoundaryState {
    return {
      hasError: true,
      errorMessage: error instanceof Error ? error.message : 'Unexpected module error',
    };
  }

  private handleReset = () => {
    this.setState({ hasError: false, errorMessage: '' });
  };

  render() {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="rounded-xl border border-red-700/60 bg-soc-surface p-6 text-center space-y-3"
        >
          <div className="w-10 h-10 rounded-lg bg-red-950/70 border border-red-800/70 flex items-center justify-center mx-auto text-red-400">
            <AlertTriangle className="w-5 h-5" aria-hidden="true" />
          </div>
          <h3 className="text-sm font-semibold text-slate-100">
            {this.props.moduleName ? `${this.props.moduleName} failed to render` : 'Module unavailable'}
          </h3>
          <p className="text-xs text-slate-400 max-w-md mx-auto">
            {this.state.errorMessage || 'An isolated rendering error occurred. Other workspace modules remain operational.'}
          </p>
          <button
            type="button"
            onClick={this.handleReset}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-soc-elevated hover:bg-slate-700 border border-soc-border-strong text-xs font-medium text-slate-100 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Retry module</span>
          </button>
        </div>
      );
    }

    return this.props.children;
  }
}

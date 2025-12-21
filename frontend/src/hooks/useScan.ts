import { useState, useCallback } from 'react';
import type { ScanRequest, ScanResult, LicenseResult, ScanType } from '../types/types';
import { scanSource, scanLicense, ApiClientError } from '../api/api';

interface UseScanState {
  result: ScanResult | LicenseResult | null;
  isLoading: boolean;
  error: string | null;
  validationErrors: Array<{ field: string; message: string }> | null;
}

interface UseScanReturn extends UseScanState {
  scan: (url: string, scanType: ScanType, options?: ScanRequest['options']) => Promise<void>;
  reset: () => void;
}

export function useScan(): UseScanReturn {
  const [state, setState] = useState<UseScanState>({
    result: null,
    isLoading: false,
    error: null,
    validationErrors: null,
  });

  const scan = useCallback(async (
    url: string,
    scanType: ScanType,
    options?: ScanRequest['options']
  ) => {
    setState({
      result: null,
      isLoading: true,
      error: null,
      validationErrors: null,
    });

    try {
      const request: ScanRequest = {
        github_url: url,
        scan_type: scanType,
        options,
      };

      let result: ScanResult | LicenseResult;
      
      if (scanType === 'license') {
        result = await scanLicense(request);
      } else {
        result = await scanSource(request);
      }

      setState({
        result,
        isLoading: false,
        error: null,
        validationErrors: null,
      });
    } catch (err) {
      if (err instanceof ApiClientError) {
        setState({
          result: null,
          isLoading: false,
          error: err.message,
          validationErrors: err.data.errors || null,
        });
      } else {
        setState({
          result: null,
          isLoading: false,
          error: err instanceof Error ? err.message : 'An unexpected error occurred',
          validationErrors: null,
        });
      }
    }
  }, []);

  const reset = useCallback(() => {
    setState({
      result: null,
      isLoading: false,
      error: null,
      validationErrors: null,
    });
  }, []);

  return {
    ...state,
    scan,
    reset,
  };
}

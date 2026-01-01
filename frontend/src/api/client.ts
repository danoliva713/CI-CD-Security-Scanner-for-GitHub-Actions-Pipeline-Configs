import { Scan, Finding, ScanCreateRequest } from '../types';

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

class ApiClient {
  private baseUrl: string;

  constructor(baseUrl: string) {
    this.baseUrl = baseUrl;
  }

  async createScan(request: ScanCreateRequest): Promise<Scan> {
    const response = await fetch(`${this.baseUrl}/api/scans`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(request),
    });

    if (!response.ok) {
      throw new Error(`Failed to create scan: ${response.statusText}`);
    }

    return response.json();
  }

  async listScans(): Promise<Scan[]> {
    const response = await fetch(`${this.baseUrl}/api/scans`);

    if (!response.ok) {
      throw new Error(`Failed to list scans: ${response.statusText}`);
    }

    return response.json();
  }

  async getScan(scanId: number): Promise<Scan> {
    const response = await fetch(`${this.baseUrl}/api/scans/${scanId}`);

    if (!response.ok) {
      throw new Error(`Failed to get scan: ${response.statusText}`);
    }

    return response.json();
  }

  async getFindings(
    scanId: number,
    filters?: { severity?: string; rule_id?: string }
  ): Promise<Finding[]> {
    const params = new URLSearchParams();
    if (filters?.severity) params.append('severity', filters.severity);
    if (filters?.rule_id) params.append('rule_id', filters.rule_id);

    const url = `${this.baseUrl}/api/findings/scan/${scanId}${
      params.toString() ? `?${params.toString()}` : ''
    }`;

    const response = await fetch(url);

    if (!response.ok) {
      throw new Error(`Failed to get findings: ${response.statusText}`);
    }

    return response.json();
  }

  async getFinding(findingId: number): Promise<Finding> {
    const response = await fetch(`${this.baseUrl}/api/findings/${findingId}`);

    if (!response.ok) {
      throw new Error(`Failed to get finding: ${response.statusText}`);
    }

    return response.json();
  }

  async exportScan(scanId: number, format: 'sarif' | 'json' | 'csv'): Promise<Blob> {
    const response = await fetch(
      `${this.baseUrl}/api/export/${scanId}?format=${format}`
    );

    if (!response.ok) {
      throw new Error(`Failed to export scan: ${response.statusText}`);
    }

    return response.blob();
  }
}

export const apiClient = new ApiClient(API_URL);

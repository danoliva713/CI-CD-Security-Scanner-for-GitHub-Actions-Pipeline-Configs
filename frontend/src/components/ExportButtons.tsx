import React from 'react';
import { apiClient } from '../api/client';

interface ExportButtonsProps {
  scanId: number;
}

const ExportButtons: React.FC<ExportButtonsProps> = ({ scanId }) => {
  const handleExport = async (format: 'sarif' | 'json' | 'csv') => {
    try {
      const blob = await apiClient.exportScan(scanId, format);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `scan-${scanId}.${format === 'sarif' ? 'sarif.json' : format}`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (err) {
      console.error('Export failed:', err);
      alert('Export failed. Please try again.');
    }
  };

  return (
    <div className="flex space-x-2">
      <button
        onClick={() => handleExport('sarif')}
        className="px-3 py-1 text-sm bg-gray-100 hover:bg-gray-200 text-gray-700 rounded border border-gray-300"
      >
        SARIF
      </button>
      <button
        onClick={() => handleExport('json')}
        className="px-3 py-1 text-sm bg-gray-100 hover:bg-gray-200 text-gray-700 rounded border border-gray-300"
      >
        JSON
      </button>
      <button
        onClick={() => handleExport('csv')}
        className="px-3 py-1 text-sm bg-gray-100 hover:bg-gray-200 text-gray-700 rounded border border-gray-300"
      >
        CSV
      </button>
    </div>
  );
};

export default ExportButtons;

import React, { useState } from 'react';
import { Scan, ScanCreateRequest } from '../types';
import { apiClient } from '../api/client';

interface NewScanProps {
  onCancel: () => void;
  onScanCreated: (scan: Scan) => void;
}

const NewScan: React.FC<NewScanProps> = ({ onCancel, onScanCreated }) => {
  const [repoPath, setRepoPath] = useState('vulnerable_workflow');
  const [fileTypes, setFileTypes] = useState<string[]>(['all']);
  const [strictness, setStrictness] = useState<'baseline' | 'strict'>('baseline');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const request: ScanCreateRequest = {
        repo_path: repoPath,
        file_types: fileTypes.includes('all') ? undefined : fileTypes,
        strictness,
      };

      const scan = await apiClient.createScan(request);
      onScanCreated(scan);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create scan');
    } finally {
      setLoading(false);
    }
  };

  const toggleFileType = (type: string) => {
    if (type === 'all') {
      setFileTypes(['all']);
    } else {
      const newTypes = fileTypes.filter((t) => t !== 'all');
      if (fileTypes.includes(type)) {
        const filtered = newTypes.filter((t) => t !== type);
        setFileTypes(filtered.length === 0 ? ['all'] : filtered);
      } else {
        setFileTypes([...newTypes, type]);
      }
    }
  };

  return (
    <div className="bg-white shadow sm:rounded-lg">
      <div className="px-4 py-5 sm:p-6">
        <h3 className="text-lg font-medium leading-6 text-gray-900 mb-4">
          Create New Scan
        </h3>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="repo-path"
              className="block text-sm font-medium text-gray-700"
            >
              Repository Path
            </label>
            <input
              type="text"
              id="repo-path"
              value={repoPath}
              onChange={(e) => setRepoPath(e.target.value)}
              className="mt-1 block w-full rounded-md border-gray-300 shadow-sm focus:border-blue-500 focus:ring-blue-500 sm:text-sm px-3 py-2 border"
              placeholder="e.g., vulnerable_workflow"
              required
            />
            <p className="mt-1 text-sm text-gray-500">
              Path relative to /repos mount point
            </p>
          </div>

          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              File Types to Scan
            </label>
            <div className="space-y-2">
              {[
                { value: 'all', label: 'All file types' },
                { value: 'workflows', label: 'GitHub Actions workflows' },
                { value: 'makefiles', label: 'Makefiles' },
                { value: 'pipeline_configs', label: 'Pipeline configs (oneflow, mpaas, etc.)' },
              ].map((option) => (
                <label key={option.value} className="flex items-center">
                  <input
                    type="checkbox"
                    checked={fileTypes.includes(option.value)}
                    onChange={() => toggleFileType(option.value)}
                    className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300 rounded"
                  />
                  <span className="ml-2 text-sm text-gray-700">{option.label}</span>
                </label>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-sm font-medium text-gray-700 mb-2">
              Strictness Level
            </label>
            <div className="space-y-2">
              <label className="flex items-center">
                <input
                  type="radio"
                  checked={strictness === 'baseline'}
                  onChange={() => setStrictness('baseline')}
                  className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300"
                />
                <span className="ml-2 text-sm text-gray-700">Baseline</span>
              </label>
              <label className="flex items-center">
                <input
                  type="radio"
                  checked={strictness === 'strict'}
                  onChange={() => setStrictness('strict')}
                  className="h-4 w-4 text-blue-600 focus:ring-blue-500 border-gray-300"
                />
                <span className="ml-2 text-sm text-gray-700">Strict</span>
              </label>
            </div>
          </div>

          {error && (
            <div className="rounded-md bg-red-50 p-4">
              <p className="text-sm text-red-800">{error}</p>
            </div>
          )}

          <div className="flex justify-end space-x-3">
            <button
              type="button"
              onClick={onCancel}
              className="px-4 py-2 border border-gray-300 rounded-md shadow-sm text-sm font-medium text-gray-700 bg-white hover:bg-gray-50 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading}
              className="px-4 py-2 border border-transparent rounded-md shadow-sm text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500 disabled:opacity-50"
            >
              {loading ? 'Creating...' : 'Start Scan'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default NewScan;

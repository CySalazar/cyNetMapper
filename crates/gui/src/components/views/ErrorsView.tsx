import { useAppStore } from '../../stores/appStore';
import { ExclamationTriangleIcon, TrashIcon } from '@heroicons/react/24/outline';

export function ErrorsView() {
  const { errors, clearErrors } = useAppStore();

  return (
    <div className="p-6">
      <div className="mb-6 flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900 dark:text-white">
            Errors
          </h1>
          <p className="text-gray-600 dark:text-gray-400">
            Application errors and warnings
          </p>
        </div>
        {errors.length > 0 && (
          <button
            onClick={clearErrors}
            className="flex items-center px-3 py-2 text-sm font-medium text-red-600 dark:text-red-400 border border-red-300 dark:border-red-700 rounded-md hover:bg-red-50 dark:hover:bg-red-900/20"
          >
            <TrashIcon className="h-4 w-4 mr-1" />
            Clear All
          </button>
        )}
      </div>

      {errors.length === 0 ? (
        <div className="text-center py-12">
          <ExclamationTriangleIcon className="mx-auto h-12 w-12 text-gray-400" />
          <h3 className="mt-2 text-sm font-medium text-gray-900 dark:text-gray-100">
            No errors
          </h3>
          <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">
            Everything is running smoothly.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {[...errors].reverse().map((error, index) => (
            <div key={index} className="bg-white dark:bg-gray-800 border border-red-200 dark:border-red-800 rounded-lg p-4">
              <div className="flex items-start">
                <ExclamationTriangleIcon className="h-5 w-5 text-red-500 mt-0.5 mr-3 flex-shrink-0" />
                <div className="flex-1">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-medium text-gray-900 dark:text-white">
                      {error.code}
                    </span>
                    <span className="text-xs text-gray-400">
                      {new Date(error.timestamp).toLocaleString()}
                    </span>
                  </div>
                  <p className="mt-1 text-sm text-gray-600 dark:text-gray-300">
                    {error.message}
                  </p>
                  {error.details && (
                    <p className="mt-1 text-xs text-gray-500 dark:text-gray-400">
                      {error.details}
                    </p>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

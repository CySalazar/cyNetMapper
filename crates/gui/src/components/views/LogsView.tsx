import { useAppStore } from '../../stores/appStore';
import { DocumentTextIcon } from '@heroicons/react/24/outline';

export function LogsView() {
  const { events } = useAppStore();

  return (
    <div className="p-6">
      <div className="mb-6">
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white">
          Logs
        </h1>
        <p className="text-gray-600 dark:text-gray-400">
          Application events and scan activity
        </p>
      </div>

      {events.length === 0 ? (
        <div className="text-center py-12">
          <DocumentTextIcon className="mx-auto h-12 w-12 text-gray-400" />
          <h3 className="mt-2 text-sm font-medium text-gray-900 dark:text-gray-100">
            No events yet
          </h3>
          <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">
            Events will appear here as scans are performed.
          </p>
        </div>
      ) : (
        <div className="bg-white dark:bg-gray-800 shadow rounded-lg overflow-hidden">
          <div className="divide-y divide-gray-200 dark:divide-gray-700 max-h-[70vh] overflow-y-auto">
            {[...events].reverse().map((event, index) => (
              <div key={index} className="px-6 py-3 hover:bg-gray-50 dark:hover:bg-gray-700">
                <div className="flex items-center justify-between">
                  <span className={`inline-flex px-2 py-0.5 text-xs font-semibold rounded ${
                    event.event_type === 'Error'
                      ? 'bg-red-100 text-red-800 dark:bg-red-900 dark:text-red-200'
                      : event.event_type === 'HostDiscovered'
                      ? 'bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200'
                      : 'bg-blue-100 text-blue-800 dark:bg-blue-900 dark:text-blue-200'
                  }`}>
                    {event.event_type}
                  </span>
                  <span className="text-xs text-gray-400">
                    {new Date(event.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                {event.data && (
                  <p className="mt-1 text-sm text-gray-600 dark:text-gray-300 truncate">
                    {typeof event.data === 'string' ? event.data : JSON.stringify(event.data).substring(0, 120)}
                  </p>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

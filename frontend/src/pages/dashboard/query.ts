/** What `useApi` hands a panel: the last answer, its error, and a way to ask again. */
export type Query<T> = { data?: T; error?: string; reload: () => void }

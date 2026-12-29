import { create } from "zustand";
import type {
  AppStatus,
  CategoryStats,
  FilterCriteria,
  QueryItem,
  ScanMode,
  ScanProgress,
  SelectionSpec,
  SortSpec,
  VolumeInfo,
} from "../types/ipc";
import { closeSession, queryEntries } from "../lib/tauri-api";

export const PAGE_SIZE = 200;
const MAX_CACHED_PAGES = 15;

const EMPTY_STATS: CategoryStats = {
  all: 0,
  images: 0,
  documents: 0,
  video: 0,
  audio: 0,
  archives: 0,
  other: 0,
};

const DEFAULT_FILTER: FilterCriteria = {
  category: null,
  health: null,
  search_query: "",
  min_size: null,
  max_size: null,
  lost_files_only: false,
  entry_status: "All",
};

export interface SelectionState {
  mode: "explicit" | "filtered";
  explicitIds: Map<number, number>; // entryId -> sizeBytes
  excludedIds: Map<number, number>; // entryId -> sizeBytes (when mode === "filtered")
}

interface RecoveryStore {
  appStatus: AppStatus | null;
  volumes: VolumeInfo[];
  loadingVolumes: boolean;
  volumeError: string | null;

  view: "drives" | "scan";
  selectedVolume: VolumeInfo | null;
  scanMode: ScanMode;

  sessionId: number | null;
  scanStatus: "idle" | "scanning" | "completed" | "cancelled" | "error";
  scanError: string | null;
  scanProgress: ScanProgress | null;
  badSectorWarnings: number;
  categoryCounts: CategoryStats;
  liveCount: number;
  deletedCount: number;

  filter: FilterCriteria;
  sort: SortSpec;
  totalMatched: number;
  totalMatchedBytes: number;
  pageCache: Map<number, QueryItem[]>;
  pendingPages: Set<number>;
  querySeq: number;

  selection: SelectionState;
  previewEntryId: number | null;
  recoveryModalOpen: boolean;

  setAppStatus: (status: AppStatus) => void;
  setVolumes: (volumes: VolumeInfo[]) => void;
  setLoadingVolumes: (loading: boolean) => void;
  setVolumeError: (err: string | null) => void;
  selectVolume: (v: VolumeInfo | null) => void;
  setScanMode: (mode: ScanMode) => void;

  resetSessionState: (newSessionId: number | null) => void;
  enterDriveSelection: () => Promise<void>;
  beginScanState: (volume: VolumeInfo) => void;
  updateScanProgress: (progress: ScanProgress) => void;
  completeScanState: (
    sessionId: number,
    counts: CategoryStats,
    liveCount: number,
    deletedCount: number,
    cancelled: boolean,
    badSectors: number
  ) => void;
  failScanState: (msg: string) => void;

  setFilter: (patch: Partial<FilterCriteria>) => void;
  setSort: (sort: SortSpec) => void;
  ensurePageLoaded: (pageIndex: number) => Promise<void>;
  reloadFirstPage: () => Promise<void>;

  toggleRowSelection: (item: QueryItem) => void;
  selectAllFiltered: () => void;
  clearSelection: () => void;
  buildSelectionSpec: () => SelectionSpec;
  selectedSummary: () => { count: number; bytes: number };
  isRowSelected: (id: number) => boolean;

  setPreviewEntryId: (id: number | null) => void;
  setRecoveryModalOpen: (open: boolean) => void;
}

function emptySelection(): SelectionState {
  return {
    mode: "explicit",
    explicitIds: new Map(),
    excludedIds: new Map(),
  };
}

export const useRecoveryStore = create<RecoveryStore>((set, get) => ({
  appStatus: null,
  volumes: [],
  loadingVolumes: false,
  volumeError: null,

  view: "drives",
  selectedVolume: null,
  scanMode: "QuickScan",

  sessionId: null,
  scanStatus: "idle",
  scanError: null,
  scanProgress: null,
  badSectorWarnings: 0,
  categoryCounts: EMPTY_STATS,
  liveCount: 0,
  deletedCount: 0,

  filter: { ...DEFAULT_FILTER },
  sort: { field: "Health", dir: "Asc" },
  totalMatched: 0,
  totalMatchedBytes: 0,
  pageCache: new Map(),
  pendingPages: new Set(),
  querySeq: 0,

  selection: emptySelection(),
  previewEntryId: null,
  recoveryModalOpen: false,

  setAppStatus: (appStatus) => set({ appStatus }),
  setVolumes: (volumes) =>
    set((s) => ({
      volumes,
      volumeError: null,
      selectedVolume: s.selectedVolume
        ? (volumes.find((v) => v.volume_guid === s.selectedVolume?.volume_guid) ?? null)
        : null,
    })),
  setLoadingVolumes: (loadingVolumes) => set({ loadingVolumes }),
  setVolumeError: (volumeError) => set({ volumeError }),
  selectVolume: (selectedVolume) => set({ selectedVolume }),
  setScanMode: (scanMode) => set({ scanMode }),

  resetSessionState: (newSessionId) =>
    set((s) => ({
      sessionId: newSessionId,
      pageCache: new Map(),
      pendingPages: new Set(),
      totalMatched: 0,
      totalMatchedBytes: 0,
      selection: emptySelection(),
      previewEntryId: null,
      recoveryModalOpen: false,
      querySeq: s.querySeq + 1,
    })),

  enterDriveSelection: async () => {
    try {
      await closeSession();
    } catch {
      // Ignore if already idle/closed
    }
    get().resetSessionState(null);
    set({
      view: "drives",
      scanStatus: "idle",
      scanError: null,
      scanProgress: null,
      badSectorWarnings: 0,
      categoryCounts: EMPTY_STATS,
      liveCount: 0,
      deletedCount: 0,
      filter: { ...DEFAULT_FILTER },
    });
  },

  beginScanState: (volume) => {
    get().resetSessionState(null);
    set({
      view: "scan",
      selectedVolume: volume,
      scanStatus: "scanning",
      scanError: null,
      scanProgress: {
        progress_pct: 0,
        files_found: 0,
        bytes_scanned: 0,
        mb_per_sec: 0,
        category_counts: EMPTY_STATS,
      },
      badSectorWarnings: 0,
      categoryCounts: EMPTY_STATS,
      liveCount: 0,
      deletedCount: 0,
      filter: { ...DEFAULT_FILTER },
    });
  },

  updateScanProgress: (progress) =>
    set({
      scanProgress: progress,
      categoryCounts: progress.category_counts,
    }),

  completeScanState: (sessionId, counts, liveCount, deletedCount, cancelled, badSectors) => {
    get().resetSessionState(sessionId);
    set({
      sessionId,
      scanStatus: cancelled ? "cancelled" : "completed",
      categoryCounts: counts,
      liveCount,
      deletedCount,
      badSectorWarnings: badSectors,
    });
    void get().reloadFirstPage();
  },

  failScanState: (msg) =>
    set({
      scanStatus: "error",
      scanError: msg,
    }),

  setFilter: (patch) => {
    set((s) => ({
      filter: { ...s.filter, ...patch },
      pageCache: new Map(),
      pendingPages: new Set(),
      // Reset selection when filter criteria changes to avoid surprising hidden selections
      selection: emptySelection(),
      querySeq: s.querySeq + 1,
    }));
    void get().reloadFirstPage();
  },

  setSort: (sort) => {
    set((s) => ({
      sort,
      pageCache: new Map(),
      pendingPages: new Set(),
      querySeq: s.querySeq + 1,
    }));
    void get().reloadFirstPage();
  },

  reloadFirstPage: async () => {
    await get().ensurePageLoaded(0);
  },

  ensurePageLoaded: async (pageIndex) => {
    const state = get();
    if (state.sessionId === null) return;
    if (state.pageCache.has(pageIndex) || state.pendingPages.has(pageIndex)) return;

    const seq = state.querySeq;
    const sessionId = state.sessionId;
    const pending = new Set(state.pendingPages);
    pending.add(pageIndex);
    set({ pendingPages: pending });

    try {
      const page = await queryEntries({
        session_id: sessionId,
        filter: state.filter,
        sort: state.sort,
        offset: pageIndex * PAGE_SIZE,
        limit: PAGE_SIZE,
      });

      // Discard out-of-order responses if filter/sort/session changed while in flight
      if (get().querySeq !== seq || get().sessionId !== sessionId) return;

      const cache = new Map(get().pageCache);
      if (cache.size >= MAX_CACHED_PAGES) {
        const oldestKey = cache.keys().next().value;
        if (oldestKey !== undefined) cache.delete(oldestKey);
      }
      cache.set(pageIndex, page.items);

      const nextPending = new Set(get().pendingPages);
      nextPending.delete(pageIndex);

      set({
        pageCache: cache,
        pendingPages: nextPending,
        totalMatched: page.total_matched,
        totalMatchedBytes: page.total_matched_bytes,
        categoryCounts: page.category_counts,
        liveCount: page.live_count,
        deletedCount: page.deleted_count,
      });
    } catch {
      const nextPending = new Set(get().pendingPages);
      nextPending.delete(pageIndex);
      set({ pendingPages: nextPending });
    }
  },

  toggleRowSelection: (item) =>
    set((s) => {
      if (s.selection.mode === "explicit") {
        const next = new Map(s.selection.explicitIds);
        if (next.has(item.id)) next.delete(item.id);
        else next.set(item.id, item.size);
        return { selection: { ...s.selection, explicitIds: next } };
      } else {
        const next = new Map(s.selection.excludedIds);
        if (next.has(item.id)) next.delete(item.id);
        else next.set(item.id, item.size);
        return { selection: { ...s.selection, excludedIds: next } };
      }
    }),

  selectAllFiltered: () =>
    set({
      selection: {
        mode: "filtered",
        explicitIds: new Map(),
        excludedIds: new Map(),
      },
    }),

  clearSelection: () => set({ selection: emptySelection() }),

  isRowSelected: (id) => {
    const sel = get().selection;
    if (sel.mode === "explicit") return sel.explicitIds.has(id);
    return !sel.excludedIds.has(id);
  },

  selectedSummary: () => {
    const s = get();
    if (s.selection.mode === "explicit") {
      let bytes = 0;
      for (const sz of s.selection.explicitIds.values()) bytes += sz;
      return { count: s.selection.explicitIds.size, bytes };
    }
    let excludedBytes = 0;
    for (const sz of s.selection.excludedIds.values()) excludedBytes += sz;
    return {
      count: Math.max(0, s.totalMatched - s.selection.excludedIds.size),
      bytes: Math.max(0, s.totalMatchedBytes - excludedBytes),
    };
  },

  buildSelectionSpec: () => {
    const s = get();
    if (s.selection.mode === "explicit") {
      return { mode: "explicit", ids: Array.from(s.selection.explicitIds.keys()) };
    }
    return {
      mode: "filtered",
      filter: s.filter,
      excluded_ids: Array.from(s.selection.excludedIds.keys()),
    };
  },

  setPreviewEntryId: (previewEntryId) => set({ previewEntryId }),
  setRecoveryModalOpen: (recoveryModalOpen) => set({ recoveryModalOpen }),
}));

package dataplane

const StorageV2 = "0g-storage-v2"

type Pointer struct {
	RootHash string `json:"root_hash"`
	Indexer  string `json:"indexer"`
	Size     int    `json:"size"`
	Storage  string `json:"storage,omitempty"`
}

type Location struct {
	Indexer string
	Relayer string
}

func (p Pointer) V2() bool { return p.Storage == StorageV2 }

func (p Pointer) Location(fallbackIndexer string) Location {
	switch {
	case p.V2():
		return Location{Indexer: fallbackIndexer, Relayer: p.Indexer}
	case p.Indexer == "":
		return Location{Indexer: fallbackIndexer}
	default:
		return Location{Indexer: p.Indexer}
	}
}

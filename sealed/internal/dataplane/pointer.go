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
	V2      bool
	From    *V2
	Brief   bool
}

func (p Pointer) V2() bool { return p.Storage == StorageV2 }

func (p Pointer) Location(fallbackIndexer string) Location {
	switch {
	case p.V2():
		return Location{V2: true}
	case p.Indexer == "":
		return Location{Indexer: fallbackIndexer}
	default:
		return Location{Indexer: p.Indexer}
	}
}

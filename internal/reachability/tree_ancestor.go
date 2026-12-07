package reachability

import m "goprune/internal/models"

func FindImportedAncestor(tree *m.DepTree, targetCoord string, importedCoords map[string]struct{}) (string, bool) {
	if tree == nil || targetCoord == "" {
		return "", false
	}
	for _, node := range tree.ByCoord[targetCoord] {
		for cur := node.Parent; cur != nil; cur = cur.Parent {
			if _, imported := importedCoords[cur.Coord]; imported {
				return cur.Coord, true
			}
		}
	}
	return "", false
}

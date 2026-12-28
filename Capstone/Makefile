.PHONY: install build validate verify extension release clean-generated

install:
	npm ci

build:
	npm run build

validate:
	npm run validate
	npm run typecheck

verify:
	npm run verify:all

extension:
	npm run package:extension

release:
	npm run release:local

clean-generated:
	node scripts/clean-generated.mjs

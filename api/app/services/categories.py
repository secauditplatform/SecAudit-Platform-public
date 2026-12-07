from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import Category, CategoryType

ALLOWED_CATEGORY_SLUGS = frozenset(
  {"linux-platform", "windows-platform", "unix-platform", "network-platform", "services"}
)

SLUG_MIGRATIONS = {
  "os-linux": "linux-platform",
  "linux": "linux-platform",
  "os-windows": "windows-platform",
  "windows": "windows-platform",
  "os-unix": "unix-platform",
  "unix": "unix-platform",
  "bsd": "unix-platform",
  "network": "network-platform",
  "network-services": "network-platform",
}

DEFAULT_CATEGORIES = [
  ("Linux Platform", "linux-platform", "os"),
  ("Windows Platform", "windows-platform", "os"),
  ("UNIX Platform", "unix-platform", "os"),
  ("Network Platform", "network-platform", "network"),
  ("Services", "services", "other"),
]


class CategoryService:
  async def list_categories(self, db: AsyncSession) -> list[Category]:
    result = await db.execute(
      select(Category)
      .where(Category.slug.in_(ALLOWED_CATEGORY_SLUGS))
      .order_by(Category.name)
    )
    return list(result.scalars().all())

  async def _upsert_category(
    self,
    db: AsyncSession,
    name: str,
    slug: str,
    cat_type: str,
  ) -> Category:
    by_slug = await db.execute(select(Category).where(Category.slug == slug))
    existing = by_slug.scalar_one_or_none()
    if existing:
      existing.name = name
      existing.category_type = CategoryType(cat_type)
      existing.parent_id = None
      await db.flush()
      return existing

    by_name = await db.execute(select(Category).where(Category.name == name))
    existing = by_name.scalar_one_or_none()
    if existing:
      existing.slug = slug
      existing.category_type = CategoryType(cat_type)
      existing.parent_id = None
      await db.flush()
      return existing

    category = Category(
      name=name,
      slug=slug,
      category_type=CategoryType(cat_type),
      parent_id=None,
    )
    db.add(category)
    await db.flush()
    return category

  async def _merge_category(self, db: AsyncSession, old_slug: str, new_slug: str) -> None:
    old_result = await db.execute(
      select(Category).options(selectinload(Category.profiles)).where(Category.slug == old_slug)
    )
    old = old_result.scalar_one_or_none()
    if not old or old_slug == new_slug:
      return

    target_result = await db.execute(select(Category).where(Category.slug == new_slug))
    target = target_result.scalar_one_or_none()
    if not target:
      old.name = next(n for n, s, _ in DEFAULT_CATEGORIES if s == new_slug)
      old.slug = new_slug
      old.category_type = CategoryType(next(t for _, s, t in DEFAULT_CATEGORIES if s == new_slug))
      old.parent_id = None
      await db.flush()
      return

    for profile in list(old.profiles):
      profile.category_id = target.id
    await db.delete(old)
    await db.flush()

  async def seed_defaults(self, db: AsyncSession) -> None:
    for name, slug, cat_type in DEFAULT_CATEGORIES:
      await self._upsert_category(db, name, slug, cat_type)

    for old_slug, new_slug in SLUG_MIGRATIONS.items():
      await self._merge_category(db, old_slug, new_slug)

    await self.prune_obsolete(db)

  async def prune_obsolete(self, db: AsyncSession) -> None:
    result = await db.execute(
      select(Category).options(selectinload(Category.profiles), selectinload(Category.children))
    )
    categories = list(result.scalars().all())

    for category in categories:
      if category.slug in ALLOWED_CATEGORY_SLUGS:
        category.parent_id = None
        continue

      for profile in list(category.profiles):
        profile.category_id = None

      for child in list(category.children):
        for profile in list(child.profiles):
          profile.category_id = None
        await db.delete(child)

      await db.delete(category)

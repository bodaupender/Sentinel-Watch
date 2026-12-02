import asyncio
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from sentinelwatch_backend.models.detection_rule import Rule
from sentinelwatch_backend.models.base import Base
from sqlalchemy import select

async def test():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    print("Tables created successfully")

    async_session = async_sessionmaker(bind=engine, expire_on_commit=False)
    async with async_session() as session:
        rule = Rule(
            name="test",
            display_name="Test Rule",
            description="test",
            rule_type="condition",
            condition="test",
            severity="medium",
            status="active",
            organization_id="test-org-id",
            mitre_techniques=["T1001"],
            mitre_tactics=["TA0001"]
        )
        session.add(rule)
        await session.commit()
        print("Rule inserted successfully")

        # Query back
        result = await session.execute(select(Rule).where(Rule.name == "test"))
        rule = result.scalar_one_or_none()
        print(f"Retrieved rule: {rule.name}, mitre_techniques: {rule.mitre_techniques}")

    await engine.dispose()

asyncio.run(test())
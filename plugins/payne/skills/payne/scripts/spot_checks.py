"""Use let-fate-decide once per review. Draws select questions, never outcomes."""

import hashlib
import json
from pathlib import Path

from draw_cards import MAJOR_ARCANA, build_minor_deck, draw_zodiac_spread

# Each question corresponds to a house in let-fate-decide's default spread.
QUESTIONS = (
    "Does the stated behavior apply at the actual entry point?",
    "Does the claim depend on a particular environment or resource limit?",
    "Do the public name, units and documentation agree with the claim?",
    "What assumption does the caller rely on, and where is it established?",
    "Does an existing example exercise a different variant of this behavior?",
    "Does a test assert this behavior or just exercise the code?",
    "Does the consumer interpret the return value as the producer intended?",
    "Does the claim still apply after a state change or a repeated call?",
    "Does the stated contract promise the behavior the review expects?",
    "Does the evidence cover the version or package the review describes?",
    "Could the test be exercising a dependency instead of this implementation?",
    "Does an early return or skipped case limit the conclusion?",
)
BATCHES = ("sample", "recheck")


def validate_draw(cards: list) -> None:
    """Apply the same deck constraints to newly drawn and saved cards."""
    if not isinstance(cards, list) or len(cards) != len(QUESTIONS):
        raise ValueError("Expected the 12 Houses spread from let-fate-decide")
    major = {name for _, name in MAJOR_ARCANA}
    minor = {name for _, name in build_minor_deck()}
    for row in cards:
        if not isinstance(row, list) or len(row) != 3:
            raise ValueError("Invalid house in let-fate-decide spread")
        for pair, deck in zip(row, (major, minor, minor), strict=True):
            if (
                not isinstance(pair, list)
                or len(pair) != 2
                or not isinstance(pair[0], str)
                or pair[0] not in deck
                or type(pair[1]) is not bool
            ):
                raise ValueError("Unexpected or repeated card in let-fate-decide spread")
            deck.remove(pair[0])


def draw(path: Path | None) -> list:
    """Keep only card identities and orientations, even for a --content spread."""
    spread = json.loads(path.read_bytes()) if path else draw_zodiac_spread()
    houses = spread["houses"]
    if not isinstance(houses, list) or len(houses) != len(QUESTIONS):
        raise ValueError("Expected the 12 Houses spread from let-fate-decide")
    suits = {name: suit for suit, name in (*MAJOR_ARCANA, *build_minor_deck())}
    result = []
    for number, house in enumerate(houses, 1):
        if house["house"] != number or len(house["cards"]) != 3:
            raise ValueError("Invalid house in let-fate-decide spread")
        row = []
        for card in house["cards"]:
            if card["suit"] != suits.get(card["card_id"]):
                raise ValueError("Invalid suit in let-fate-decide spread")
            row.append([card["card_id"], card["reversed"]])
        result.append(row)
    validate_draw(result)
    return result


def assignments(state: dict, batch: str) -> list[dict]:
    """Pick distinct angles and rotate through claims before repeating one."""
    cards = state["draw"]
    seed = json.dumps(cards).encode()

    def order(value):
        return hashlib.sha256(seed + str(value).encode()).digest()

    houses = sorted(range(len(QUESTIONS)), key=order)
    claims = sorted(state["writer"]["claims"], key=lambda c: order(c["id"]))
    count = min(3, len(claims))
    offset = BATCHES.index(batch) * count
    challenges = {c["id"]: c for c in state.get("challenger", {}).get("challenges", [])}
    jobs = []
    for index in range(offset, offset + count):
        house = houses[index]
        claim = claims[index % len(claims)]
        challenge = challenges.get(claim["id"]) if batch == "recheck" else None
        refs = claim["sources"] + (challenge["sources"] if challenge else [])
        paths = list(dict.fromkeys(ref.rpartition(":")[0] for ref in claim["sources"]))
        if challenge:
            # Reserve the third slot for a file the challenger adds, if any.
            cited = [ref.rpartition(":")[0] for ref in challenge["sources"]]
            added = [path for path in cited if path not in paths]
            paths = paths[:2] + (added or cited) + paths[2:]
        for link in state["structure"]["module_links"]:
            if link["source"] in paths[:1]:
                paths.append(link["target"])
            if link["target"] in paths[:1]:
                paths.append(link["source"])
        files = list(dict.fromkeys(paths + state["structure"]["parsed"]))[:3]
        jobs.append(
            {
                "id": f"Q{index + 1}",
                "house": house + 1,
                "question": QUESTIONS[house],
                "focus": "exceptions" if cards[house][0][1] else "ordinary use",
                "claim_id": claim["id"],
                "claim": claim["claim"],
                "challenge": challenge["reason"] if challenge else "",
                "scope": state["inventory"]["scope"],
                "files": files,
                "anchors": [ref for ref in refs if ref.rpartition(":")[0] in files],
                "tests": state["tests"]["status"],
            }
        )
    return jobs


def observations(state: dict):
    for batch in BATCHES:
        if batch in state:
            jobs = {job["id"]: job for job in assignments(state, batch)}
            for row in state[batch]["checks"]:
                yield jobs[row["id"]], row

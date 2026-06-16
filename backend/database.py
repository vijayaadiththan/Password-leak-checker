"""
database.py
===========
SQLite database management for the Password Leak Checker.

Responsibilities:
    - Create and initialise ``database.db`` in the same directory as this file.
    - Define the ``leaked_passwords`` table schema.
    - Seed the table with SHA-256 hashes of ~1000 commonly leaked passwords.
    - Expose :func:`check_hash` for O(1) hash lookups.

Security:
    - Plain-text passwords appear ONLY in the ``_COMMON_PASSWORDS`` list below,
      which is used exclusively for seeding and never exposed via any API.
    - The database stores ONLY hexadecimal SHA-256 digests.
    - Once seeded, the seeding list is not accessible at runtime.
"""

from __future__ import annotations

import hashlib
import logging
import sqlite3
from pathlib import Path
from typing import List

logger = logging.getLogger(__name__)

# Absolute path to the database file (same directory as this module)
DB_PATH: Path = Path(__file__).parent / "database.db"

# ---------------------------------------------------------------------------
# Commonly leaked passwords — ONLY used for initial seeding.
# Source: curated from public breach data (SecLists, HIBP top lists, etc.)
# Plain-text passwords are hashed before insertion and never stored as-is.
# ---------------------------------------------------------------------------
_COMMON_PASSWORDS: List[str] = [
    # ── Numeric sequences ─────────────────────────────────────────────────
    "123456", "1234567", "12345678", "123456789", "1234567890",
    "12345", "1234", "123", "12", "1",
    "111111", "1111111", "11111111", "111111111",
    "222222", "333333", "444444", "555555", "666666",
    "777777", "888888", "999999", "000000",
    "22222222", "33333333", "44444444", "55555555",
    "66666666", "77777777", "88888888", "99999999", "00000000",
    "123123", "321321", "123321", "112233", "121212",
    "010101", "020202", "030303", "696969", "654321",
    "987654321", "147258369", "159753", "147258", "258369",
    "369258", "741852963", "123654", "456789", "789456",
    "112358", "314159", "271828",
    # ── Password variants ─────────────────────────────────────────────────
    "password", "password1", "password12", "password123", "password1234",
    "password12345", "password123456", "passwords", "passw0rd",
    "p@ssword", "p@ssw0rd", "pa$$word", "pa$$w0rd",
    "Password1", "Password123", "password!", "password1!",
    "pass", "pass1", "pass12", "pass123", "pass1234",
    "passwd", "passwd1", "passwd123", "pass@123",
    "passpass", "mypassword", "mypass", "testpassword",
    # ── Keyboard walks ───────────────────────────────────────────────────
    "qwerty", "qwerty1", "qwerty12", "qwerty123", "qwerty1234",
    "qwertyuiop", "qwert", "qwerty!", "qwerty!1", "qwerty@1",
    "asdfgh", "asdfghjkl", "asdf1234", "asdfasdf", "asdf",
    "zxcvbn", "zxcvbnm", "zxcvbn1",
    "qazwsx", "qazwsxedc", "wsxedc", "edcrfv",
    "1q2w3e", "1q2w3e4r", "1q2w3e4r5t", "1q2w3e4r5t6y",
    "!qaz@wsx", "!QAZ2wsx", "qwerasdf", "asdfzxcv",
    "abcd", "abcde", "abcdef", "abcdefg", "abcdefgh", "abcdefghi",
    "abc123", "abc1234", "abc12345", "abc@123",
    "abcd1234", "abcde12345",
    # ── Admin / System ────────────────────────────────────────────────────
    "admin", "admin1", "admin12", "admin123", "admin1234", "admin12345",
    "admin!@#", "Admin123", "admin@123", "admin@1", "@dmin123",
    "administrator", "administrator1", "root", "toor", "rootroot",
    "root123", "root1234",
    "user", "user1", "user123", "user1234", "user@123",
    "login", "login1", "login123",
    "welcome", "welcome1", "welcome123", "welcome@123",
    "letmein", "letmein1", "letmein123",
    "changeme", "changeme1", "change123", "change_me",
    "default", "default1", "default123",
    "temp", "temp1", "temp123", "temp1234",
    "test", "test1", "test12", "test123", "test1234", "testing",
    "testing1", "testing123",
    "demo", "demo1", "demo123",
    "setup", "setup1", "install", "install1",
    "system", "system1", "system123",
    "access", "access1", "access123",
    "secret", "secret1", "secret123", "secretkey",
    # ── Common words ─────────────────────────────────────────────────────
    "iloveyou", "iloveyou1", "iloveyou2", "ilove", "loveyou", "love",
    "love123", "love1234", "loveme", "lovelife",
    "monkey", "monkey1", "monkey123", "monkey12",
    "dragon", "dragon1", "dragon123", "dragon12",
    "master", "master1", "master12", "master123", "masterkey",
    "sunshine", "sunshine1", "sunshine123",
    "princess", "princess1", "princess123",
    "shadow", "shadow1", "shadow123", "shadow12",
    "superman", "superman1", "superman123",
    "batman", "batman1", "batman123",
    "spiderman", "spiderman1",
    "ironman", "ironman1",
    "starwars", "star123",
    "football", "football1", "football12",
    "baseball", "baseball1",
    "soccer", "soccer1", "soccer123",
    "basketball", "basketball1",
    "hockey", "hockey1",
    "trustno1", "trust123",
    "freedom", "freedom1", "freedom123",
    "whatever", "whatever1",
    "matrix", "matrix1", "matrix123",
    "maverick", "maverick1",
    "phoenix", "phoenix1", "phoenix123",
    "apple", "apple1", "apple123", "apple1234",
    "tiger", "tiger1", "tiger123",
    "ninja", "ninja1", "ninja123",
    "hunter", "hunter1", "hunter2", "hunter123",
    "ranger", "ranger1", "ranger123",
    "cookie", "cookie1", "cookie123",
    "cheese", "cheese1", "cheese123",
    "hello", "hello1", "hello123", "hello12345",
    "magic", "magic1", "magic123",
    "wizard", "wizard1", "wizard123",
    "warrior", "warrior1", "warrior123",
    "soldier", "soldier1",
    "captain", "captain1", "captain123",
    "computer", "computer1", "computer123",
    "internet", "internet1",
    "samsung", "samsung1", "samsung123",
    "google", "google1", "google123",
    "facebook", "facebook1", "facebook123",
    "twitter", "twitter1",
    "summer", "summer1", "summer123",
    "winter", "winter1", "winter123",
    "spring", "spring1", "spring123",
    "happy", "happy1", "happy123", "happiness",
    "money", "money1", "money123",
    "flower", "flower1", "flowers",
    "lovely", "lovely1",
    "forever", "forever1", "forever21",
    "always", "always1",
    "nothing", "nothing1",
    "something", "someone",
    "anything", "everything",
    "killer", "killer1", "killer123",
    "death", "death1",
    "devil", "devil1", "devil123",
    "angel", "angel1", "angel123",
    "heaven", "heaven1",
    "blessed", "blessed1",
    "jesus", "jesus1", "jesus123",
    "god", "god1", "god123",
    # ── Names with numbers ────────────────────────────────────────────────
    "michael", "michael1", "michael123",
    "jennifer", "jennifer1",
    "jessica", "jessica1", "jessica123",
    "ashley", "ashley1", "ashley123",
    "emily", "emily1", "emily123",
    "joshua", "joshua1",
    "andrew", "andrew1", "andrew123",
    "thomas", "thomas1", "thomas123",
    "daniel", "daniel1", "daniel123",
    "amanda", "amanda1", "amanda123",
    "david", "david1", "david123",
    "james", "james1", "james123",
    "robert", "robert1", "robert123",
    "john", "john1", "john123", "john1234",
    "mary", "mary1", "mary123",
    "mike", "mike1", "mike123",
    "sarah", "sarah1", "sarah123",
    "alex", "alex1", "alex123", "alex1234",
    "chris", "chris1", "chris123",
    "brian", "brian1", "brian123",
    "kevin", "kevin1", "kevin123",
    "ryan", "ryan1", "ryan123",
    "lisa", "lisa1", "lisa123",
    "anna", "anna1", "anna123",
    "kate", "kate1", "kate123",
    "emma", "emma1", "emma123",
    "sophia", "sophia1", "sophia123",
    "olivia", "olivia1",
    "jacob", "jacob1", "jacob123",
    "ethan", "ethan1", "ethan123",
    "mason", "mason1", "mason123",
    "noah", "noah1", "noah123",
    "liam", "liam1", "liam123",
    "ava", "ava1", "ava123",
    "hannah", "hannah1",
    "grace", "grace1", "grace123",
    "chloe", "chloe1", "chloe123",
    "megan", "megan1",
    "madison", "madison1",
    "victoria", "victoria1",
    "elizabeth", "elizabeth1",
    "natalie", "natalie1",
    "nicholas", "nicholas1",
    "tyler", "tyler1", "tyler123",
    "brandon", "brandon1",
    "austin", "austin1", "austin123",
    "logan", "logan1", "logan123",
    "justin", "justin1", "justin123",
    "jonathan", "jonathan1",
    "nathan", "nathan1",
    "benjamin", "benjamin1",
    "samantha", "samantha1",
    "stephanie", "stephanie1",
    "rebecca", "rebecca1",
    "lauren", "lauren1", "lauren123",
    "rachel", "rachel1", "rachel123",
    "mia", "mia1", "mia123",
    "zoe", "zoe1", "zoe123",
    "lily", "lily1", "lily123",
    "jack", "jack1", "jack123",
    "henry", "henry1", "henry123",
    "harry", "harry1", "harry123",
    "oliver", "oliver1",
    "william", "william1",
    "george", "george1", "george123",
    "charlie", "charlie1", "charlie123",
    "max", "max1", "max123",
    "sam", "sam1", "sam123",
    "tom", "tom1", "tom123",
    "ben", "ben1", "ben123",
    "dan", "dan1", "dan123",
    "joe", "joe1", "joe123",
    "matt", "matt1", "matt123",
    "kim", "kim1", "kim123",
    "amy", "amy1", "amy123",
    "bob", "bob1", "bob123", "bob1234",
    "bill", "bill1", "bill123",
    "jim", "jim1", "jim123",
    "rick", "rick1", "rick123",
    "nick", "nick1", "nick123",
    "mark", "mark1", "mark123",
    "paul", "paul1", "paul123",
    "frank", "frank1", "frank123",
    "scott", "scott1", "scott123",
    "jeff", "jeff1", "jeff123",
    "eric", "eric1", "eric123",
    "adam", "adam1", "adam123",
    "sean", "sean1", "sean123",
    "peter", "peter1", "peter123",
    "steven", "steven1", "steven123",
    "jason", "jason1", "jason123",
    "gary", "gary1", "gary123",
    "edward", "edward1",
    "richard", "richard1",
    "charles", "charles1",
    "joseph", "joseph1",
    "matthew", "matthew1",
    "aaron", "aaron1", "aaron123",
    "victor", "victor1", "victor123",
    "ivan", "ivan1", "ivan123",
    "leo", "leo1", "leo123",
    "luke", "luke1", "luke123",
    "jake", "jake1", "jake123",
    "kyle", "kyle1", "kyle123",
    "chad", "chad1",
    "brad", "brad1",
    "troy", "troy1", "troy123",
    "dean", "dean1", "dean123",
    "lance", "lance1",
    "bart", "bart1",
    "homer", "homer1",
    # ── Years & dates ─────────────────────────────────────────────────────
    "2000", "2001", "2002", "2003", "2004", "2005",
    "2006", "2007", "2008", "2009", "2010", "2011",
    "2012", "2013", "2014", "2015", "2016", "2017",
    "2018", "2019", "2020", "2021", "2022", "2023", "2024",
    "19800101", "19850101", "19900101", "19950101",
    "20000101", "20010101", "20050101", "20100101", "20200101",
    # ── Month & day names ─────────────────────────────────────────────────
    "january", "february", "march", "april", "june",
    "july", "august", "september", "october", "november", "december",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    # ── Technology ────────────────────────────────────────────────────────
    "linux", "linux1", "linux123",
    "windows", "windows1",
    "android", "android1", "android123",
    "iphone", "iphone1",
    "cisco", "cisco1", "cisco123",
    "oracle", "oracle1", "oracle123",
    "mysql", "mysql1", "mysql123",
    "python", "python1", "python123",
    "java", "java1", "java123",
    "ruby", "ruby1", "ruby123",
    "php", "php1", "php123",
    "hack", "hacker", "hacker1", "hacking",
    "cyber", "cyber1", "cyber123",
    "xbox", "xbox1", "xbox123",
    "playstation", "ps4", "ps5",
    "nintendo", "mario", "mario1",
    "zelda", "zelda1",
    "pokemon", "pokemon1", "pikachu",
    "minecraft", "minecraft1",
    "fortnite", "fortnite1",
    "roblox", "roblox1",
    "gamer", "gamer1", "gamer123",
    # ── Colors ────────────────────────────────────────────────────────────
    "blue", "blue1", "blue123",
    "red", "red1", "red123",
    "green", "green1", "green123",
    "black", "black1", "black123",
    "white", "white1", "white123",
    "yellow", "yellow1",
    "pink", "pink1", "pink123",
    "orange", "orange1",
    "purple", "purple1",
    "silver", "silver1",
    "golden", "golden1",
    # ── Animals ───────────────────────────────────────────────────────────
    "lion", "lion1",
    "wolf", "wolf1", "wolf123",
    "bear", "bear1", "bear123",
    "eagle", "eagle1", "eagle123",
    "falcon", "falcon1",
    "hawk", "hawk1",
    "cobra", "cobra1",
    "panther", "panther1",
    "cheetah", "cheetah1",
    "leopard", "leopard1",
    "panda", "panda1",
    "penguin", "penguin1",
    "dolphin", "dolphin1",
    "shark", "shark1", "shark123",
    "horse", "horse1", "horse123",
    "cat", "cat123", "cats",
    "dog", "dog123", "dogs",
    # ── Food & drinks ─────────────────────────────────────────────────────
    "pizza", "pizza1", "pizza123",
    "burger", "burger1",
    "coffee", "coffee1", "coffee123",
    "beer", "beer1", "beer123",
    "wine", "wine1",
    "vodka", "vodka1",
    "whiskey", "whiskey1",
    "chocolate", "chocolate1",
    "vanilla", "vanilla1",
    "cherry", "cherry1",
    "mango", "mango1",
    "banana", "banana1",
    # ── Sports teams ─────────────────────────────────────────────────────
    "lakers", "lakers1", "lakers123",
    "celtics", "celtics1",
    "yankees", "yankees1", "yankees123",
    "redsox", "redsox1",
    "cowboys", "cowboys1",
    "patriots", "patriots1",
    "bulls", "bulls1",
    "warriors", "warriors1",
    # ── Pop culture ───────────────────────────────────────────────────────
    "yoda", "yoda1",
    "skywalker", "jedi", "jedi123",
    "vader", "vader1",
    "hobbit", "hobbit1",
    "gandalf", "gandalf1",
    "frodo", "frodo1",
    "hermione", "hermione1",
    "dumbledore", "dumbledore1",
    "voldemort", "voldemort1",
    "sherlock", "sherlock1",
    "bond007", "007bond",
    "joker", "joker1", "joker123",
    "thanos", "thanos1",
    "thor", "thor1", "thor123",
    "hulk", "hulk1",
    "flash", "flash1",
    "kirk", "kirk1",
    "picard", "picard1",
    "spock", "spock1",
    "ncc1701", "startrek1",
    # ── Common substitutions / leet speak ─────────────────────────────────
    "p@ssword", "p@ss123", "pa55word", "pa55w0rd",
    "P@55word", "P@ssw0rd", "passw0rd1",
    "abc@123", "Abc@123",
    "admin@123", "admin@1234",
    "user@123", "user@1234",
    "hello@123", "welcome@123",
    "india@123", "pakistan@1",
    "test@123", "test@1234",
    "qwerty@123", "dragon@123",
    "ninja@123", "samsung@1", "apple@123",
    # ── Misc & general ────────────────────────────────────────────────────
    "opensesame", "openup",
    "lovelife", "myheart", "mylife",
    "trustme", "keepout",
    "topgun", "topgun1",
    "badboy", "badboy1",
    "goodboy", "goodgirl",
    "bigboy", "bigman",
    "theboss", "bigboss",
    "godmode", "godlike",
    "letmepass", "nopassword",
    "noway", "nopass",
    "galaxy", "galaxy1", "galaxy123",
    "universe", "universe1",
    "space", "space1", "space123",
    "nova", "nova1", "nova123",
    "alpha", "alpha1", "alpha123",
    "beta", "beta1", "beta123",
    "omega", "omega1", "omega123",
    "delta", "delta1", "delta123",
    "sigma", "sigma1",
    "power", "power1", "power123",
    "energy", "energy1",
    "force", "force1", "force123",
    "storm", "storm1", "storm123",
    "thunder", "thunder1",
    "lightning", "lightning1",
    "fire", "fire1", "fire123",
    "ocean", "ocean1",
    "river", "river1",
    "mountain", "mountain1",
    "forest", "forest1",
    "beach", "beach1", "beach123",
    "city", "city1", "city123",
    "house", "house1", "house123",
    "home", "home1", "home123",
    "school", "school1", "school123",
    "college", "college1",
    "music", "music1", "music123",
    "dance", "dance1", "dance123",
    "movie", "movie1", "movie123",
    "book", "book1", "book123",
    "dream", "dream1", "dream123",
    "heart", "heart1", "heart123",
    "life", "life1", "life123",
    "hero", "hero1", "hero123",
    "legend", "legend1",
    "champion", "champ1",
    "winner", "winner1",
    "super", "super1", "super123",
    "ultra", "ultra1",
    "mega", "mega1", "mega123",
    "turbo", "turbo1",
    "nitro", "nitro1",
    "gold", "gold1", "gold123",
    "diamond", "diamond1",
    "crystal", "crystal1",
    "elite", "elite1",
    "premium", "premium1",
    "pro", "pro1", "pro123",
    "work", "work1", "work123",
    "office", "office1",
    "business", "business1",
    "project", "project1",
    "manager", "manager1",
    "london", "london1",
    "paris", "paris1",
    "berlin", "berlin1",
    "tokyo", "tokyo1",
    "sydney", "sydney1",
    "chicago", "chicago1",
    "houston", "houston1",
    "dallas", "dallas1",
    "boston", "boston1",
    "miami", "miami1",
    "canada", "canada1",
    "russia", "russia1",
    "china", "china1",
    "japan", "japan1",
    "india", "india1",
    "birthday", "birthday1",
    "christmas", "christmas1",
    "halloween", "halloween1",
    "newyear", "newyear1",
    "party", "party1", "party123",
    "vacation", "vacation1",
    "weekend", "weekend1",
    "computer1", "laptop", "laptop1",
    "network", "network1",
    "server", "server1", "server123",
    "backup", "backup1",
    "security", "security1",
    "private", "private1",
    "public", "public1",
    "freedom", "freedom123",
    "perfect", "perfect1",
    "awesome", "awesome1",
    "amazing", "amazing1",
    "cool", "cool1", "cool123",
    "sweet", "sweet1", "sweet123",
    "nice", "nice1", "nice123",
    "great", "great1",
    "best", "best1", "best123",
    "password!", "password@",
    "admin!", "admin@",
    "qwerty!", "asdf!",
    "hello!", "welcome!",
    "1234!", "123456!",
    "sunshine2", "sunshine2024",
    "dragon2", "dragon2024",
    "master2", "master2024",
    "shadow2", "shadow2024",
    "monkey2", "monkey2024",
    "password2", "password2024",
    "admin2", "admin2024",
]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _sha256(plain: str) -> str:
    """Return the lowercase SHA-256 hexdigest of a UTF-8 encoded string."""
    return hashlib.sha256(plain.encode("utf-8")).hexdigest()


def _get_connection() -> sqlite3.Connection:
    """
    Open and return a SQLite connection to ``DB_PATH``.

    The connection uses ``check_same_thread=False`` so it is safe to use
    from the FastAPI event loop thread.
    """
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def initialize_database() -> None:
    """
    Create the database schema and seed it with password hashes.

    This function is idempotent — calling it multiple times is safe.
    Seeding is skipped if the ``leaked_passwords`` table already contains rows.
    """
    logger.info("Initialising database at %s", DB_PATH)

    with _get_connection() as conn:
        cursor = conn.cursor()

        # Create table if it does not already exist
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS leaked_passwords (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                password_hash TEXT    NOT NULL UNIQUE
            );
            """
        )
        conn.commit()

        # Check whether the table is already seeded
        row = cursor.execute("SELECT COUNT(*) AS cnt FROM leaked_passwords").fetchone()
        existing_count: int = row["cnt"]

        if existing_count > 0:
            logger.info(
                "Database already seeded with %d password hashes — skipping.",
                existing_count,
            )
            return

        # Build deduplicated hash set
        hashes: set[str] = {_sha256(pw) for pw in _COMMON_PASSWORDS}

        # Batch insert
        cursor.executemany(
            "INSERT OR IGNORE INTO leaked_passwords (password_hash) VALUES (?)",
            [(h,) for h in hashes],
        )
        conn.commit()

        inserted = cursor.execute(
            "SELECT COUNT(*) AS cnt FROM leaked_passwords"
        ).fetchone()["cnt"]

        logger.info("Database seeded with %d SHA-256 password hashes.", inserted)


def check_hash(sha256_hex: str) -> bool:
    """
    Check whether a SHA-256 hash exists in the leaked-passwords table.

    Args:
        sha256_hex: A lowercase 64-character hexadecimal SHA-256 digest.

    Returns:
        ``True`` if the hash is found; ``False`` otherwise.

    Raises:
        RuntimeError: If the database query fails.
    """
    try:
        with _get_connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM leaked_passwords WHERE password_hash = ? LIMIT 1",
                (sha256_hex,),
            ).fetchone()
            return row is not None
    except sqlite3.Error as exc:
        logger.error("Database error during hash lookup: %s", exc)
        raise RuntimeError("Database lookup failed.") from exc

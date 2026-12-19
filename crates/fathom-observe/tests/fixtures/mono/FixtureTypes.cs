using System.Collections.Generic;

namespace Fathom.Fixture
{
    public class NestedStats
    {
        public int Level;
        public double Ratio;

        public NestedStats(int level, double ratio)
        {
            Level = level;
            Ratio = ratio;
        }
    }

    public class PlayerEntity
    {
        public int Health;
        public float Speed;
        public string Name;
        public NestedStats Stats;
        private long _secretToken;
        public static int TotalSpawned;

        public PlayerEntity(int health, float speed, string name, long secretToken)
        {
            Health = health;
            Speed = speed;
            Name = name;
            _secretToken = secretToken;
            Stats = new NestedStats(health / 10, speed * 0.5);
            TotalSpawned++;
        }

        public void Heal(int amount)
        {
            Health += amount;
        }

        public int GetHealth()
        {
            return Health;
        }

        public long RevealToken()
        {
            return _secretToken;
        }
    }

    public class GameRegistry
    {
        public static List<PlayerEntity> All = new List<PlayerEntity>();
        public static PlayerEntity Current;

        public static void Register(PlayerEntity entity)
        {
            All.Add(entity);
            Current = entity;
        }

        public static int Count()
        {
            return All.Count;
        }
    }
}
